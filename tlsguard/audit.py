"""Connects to one host and gathers what the grade is made from."""
from __future__ import annotations

import socket
import ssl
import warnings
from typing import Optional, Tuple

from . import grading
from .certs import build_cert_info, decode_der
from .models import HostAudit
from .protocols import allow_old, probe_all

DEFAULT_PORT = 443
NO_ANSWER = "no answer in time"


def parse_target(target: str, default_port: int = DEFAULT_PORT) -> Tuple[str, int]:
    """Take example.com, example.com:8443, an address or a URL apart into host
    and port."""
    target = target.strip()
    if "://" in target:
        target = target.split("://", 1)[1]
    target = target.rstrip("/")
    if "/" in target:
        target = target.split("/", 1)[0]
    if target.startswith("[") and "]" in target:  # bracketed IPv6
        host, _, rest = target[1:].partition("]")
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                return host, default_port
        return host, default_port
    if target.count(":") == 1:
        host, _, port = target.partition(":")
        try:
            return host, int(port)
        except ValueError:
            return target, default_port
    return target, default_port


def _tcp_reachable(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _judging() -> ssl.SSLContext:
    """The checks of a browser. Python 3.13 and newer ask for more and turn down
    many an internal authority that browsers accept, so the grade would depend on
    the Python it ran with."""
    ctx = ssl.create_default_context()
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def _legacy(ctx: ssl.SSLContext) -> ssl.SSLContext:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    allow_old(ctx)
    return ctx


def _handshake(host: str, port: int, timeout: float, ctx: ssl.SSLContext):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert(binary_form=True), ssock.version(), ssock.cipher()


def _verified_handshake(host: str, port: int, timeout: float):
    """Return (state, reason, version, cipher). The state is "trusted",
    "untrusted" when the certificate was looked at and turned down, or "failed"
    when no session came about and nothing can be said of the certificate."""
    reason = ""
    # first as a browser would, then with what only an old server still speaks
    for ctx in (_judging(), _legacy(_judging())):
        try:
            _, version, cipher = _handshake(host, port, timeout, ctx)
            return "trusted", "", version, cipher
        except ssl.SSLCertVerificationError as exc:
            return "untrusted", (getattr(exc, "verify_message", "") or str(exc)), "", None
        except ssl.SSLError as exc:
            reason = reason or (getattr(exc, "reason", "") or str(exc)).replace("_", " ").lower()
        except (socket.timeout, TimeoutError):
            return "failed", NO_ANSWER, "", None
        except OSError as exc:
            reason = reason or (exc.strerror or str(exc)).lower()
    return "failed", reason, "", None


def _cert_and_params(host: str, port: int, timeout: float):
    for ctx in (ssl._create_unverified_context(), _legacy(ssl._create_unverified_context())):
        try:
            return _handshake(host, port, timeout, ctx)
        except (socket.timeout, TimeoutError):
            break
        except (OSError, ValueError):
            continue
    return None, "", None


def _fetch_hsts(host: str, port: int, timeout: float) -> Tuple[bool, Optional[str]]:
    """Return whether the port speaks HTTP, and the header when it is there."""
    ctx = _legacy(ssl._create_unverified_context())
    request = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Connection: close\r\n"
        "User-Agent: TLSGuard\r\n"
        "Accept: */*\r\n\r\n"
    )
    data = b""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ssock.sendall(request.encode("ascii", "replace"))
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
    except (OSError, ValueError):
        pass  # what arrived before the connection broke still counts
    if not data.startswith(b"HTTP/"):
        return False, None
    for line in data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace").split("\r\n"):
        if line.lower().startswith("strict-transport-security:"):
            return True, line.split(":", 1)[1].strip()
    return True, None


def audit_host(host: str, port: int = DEFAULT_PORT, timeout: float = 8.0,
               min_expiry_days: int = 30, check_protocols: bool = True,
               check_hsts: bool = True) -> HostAudit:
    """Audit one host, over nine short connections, or up to eleven when it refuses
    what a current client offers."""
    audit = HostAudit(host=host, port=port)

    if not _tcp_reachable(host, port, timeout):
        audit.reachable = False
        audit.error = "could not connect"
        grading.evaluate(audit, min_expiry_days)
        return audit
    audit.reachable = True

    state, reason, v1, c1 = _verified_handshake(host, port, timeout)
    audit.trusted = state == "trusted"
    audit.trust_reason = reason
    if reason == NO_ANSWER:  # and there is no use in waiting six times more
        audit.error, audit.http = reason, False
        grading.evaluate(audit, min_expiry_days)
        return audit

    der, v2, c2 = _cert_and_params(host, port, timeout)
    version = v1 or v2
    cipher = c1 or c2
    if cipher:
        audit.negotiated_version = version
        audit.negotiated_cipher = cipher[0]
    audit.forward_secrecy = grading.has_forward_secrecy(version, audit.negotiated_cipher)

    if der:
        audit.cert = build_cert_info(decode_der(der), der, host)
    if state == "failed":
        # No session, so there is no grade to give: the port may not speak TLS,
        # may ask for a certificate of ours, or may be slow today.
        audit.error = reason or "no TLS session"

    if check_protocols:
        audit.protocols = probe_all(host, port, timeout)
    audit.http = False
    if check_hsts and not audit.error:
        audit.http, audit.hsts = _fetch_hsts(host, port, timeout)

    grading.evaluate(audit, min_expiry_days)
    return audit
