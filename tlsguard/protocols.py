"""Ask a server for each version of TLS in turn.

One connection for each version, pinned to that version alone. A handshake means
that the server takes it, a refusal that it does not. When this machine cannot
offer the version, or the server gives no answer in time, the result is
"untested": nothing was learned, and nothing is claimed.
"""
from __future__ import annotations

import socket
import ssl
import warnings
from typing import List

from .models import ProtocolResult

# Ordered oldest to newest. Some names may be missing on very old builds.
_VERSION_NAMES = [
    ("SSL 3.0", "SSLv3"),
    ("TLS 1.0", "TLSv1"),
    ("TLS 1.1", "TLSv1_1"),
    ("TLS 1.2", "TLSv1_2"),
    ("TLS 1.3", "TLSv1_3"),
]

# Errors that mean the local library, not the server, declined the version.
_LOCAL_LIMITS = {"NO_PROTOCOLS_AVAILABLE"}


def _supported_versions():
    out = []
    for label, attr in _VERSION_NAMES:
        ver = getattr(ssl.TLSVersion, attr, None)
        if ver is not None:
            out.append((label, ver))
    return out


def allow_old(ctx: ssl.SSLContext) -> None:
    """Let this context offer what current systems switch off.

    OpenSSL 3 does not speak TLS 1.0 and 1.1 above security level 0, so without
    this every server looks as if the question had never been asked. It is used
    to ask the question only, and nothing private goes over such a connection.
    """
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass  # LibreSSL has no security levels and needs none of this


def probe_protocol(host: str, port: int, version, timeout: float) -> str:
    ctx = ssl._create_unverified_context()
    allow_old(ctx)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ctx.minimum_version = version
            ctx.maximum_version = version
    except (ValueError, OSError):
        return "untested"

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return "supported"
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", "") or ""
        if reason in _LOCAL_LIMITS:
            return "untested"
        return "refused"
    except (socket.timeout, TimeoutError):
        return "untested"
    except OSError:
        return "refused"  # many servers close the connection and say nothing


def probe_all(host: str, port: int, timeout: float) -> List[ProtocolResult]:
    results = []
    for label, version in _supported_versions():
        results.append(ProtocolResult(label, probe_protocol(host, port, version, timeout)))
    return results
