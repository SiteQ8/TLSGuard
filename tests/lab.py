"""Thirteen servers on this machine: two that are right, and eleven with a fault to find.

    python tests/lab.py            what TLSGuard says about them
    python tests/lab.py --format json

It needs the openssl command. The names end in .example and lead to 127.0.0.1 inside
this process only, so nothing leaves the machine. The certificates come from an authority
that is made for the run and thrown away after it.
"""
import contextlib
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# name: (days the certificate lasts, name in it, settings of the server)
HOSTS = {
    "good.example": (180, "good.example", {}),
    "soon.example": (12, "soon.example", {}),
    "very-soon.example": (3, "very-soon.example", {}),
    "expired.example": (-5, "expired.example", {}),
    "wrong-name.example": (180, "other.example", {}),
    "self-signed.example": (180, "self-signed.example", {"self_signed": True}),
    "old-versions.example": (180, "old-versions.example", {"oldest": "TLSv1"}),
    "only-old.example": (180, "only-old.example", {"oldest": "TLSv1", "newest": "TLSv1_1"}),
    "no-secrecy.example": (180, "no-secrecy.example", {"newest": "TLSv1_2", "ciphers": "AES128-GCM-SHA256"}),
    "no-hsts.example": (180, "no-hsts.example", {"hsts": None}),
    "mail.example": (180, "mail.example", {"banner": b"* OK ready\r\n"}),
}
SILENT = "silent.example"     # takes the connection and never answers
NO_TLS = "plain.example"      # answers, but not in TLS


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def certificates(folder):
    ca = folder / "ca"
    openssl("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", f"{ca}.key", "-out", f"{ca}.pem", "-days", 3650, "-subj", "/O=Lab Authority/CN=Lab Authority")
    # "openssl ca" and not "x509 -req", because only it takes an end that has passed
    (folder / "ca.cnf").write_text(f"[ca]\ndefault_ca=lab\n[lab]\ndatabase={folder}/index\nserial={folder}/serial\nnew_certs_dir={folder}\ndefault_md=sha256\npolicy=any\n[any]\ncommonName=supplied\n")
    (folder / "index").touch()
    (folder / "serial").write_text("01\n")
    for host, (days, name, how) in HOSTS.items():
        f = folder / host
        extension = folder / f"{host}.ext"
        extension.write_text(f"subjectAltName=DNS:{name}\nbasicConstraints=CA:FALSE\n")
        openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-keyout", f"{f}.key", "-out", f"{f}.csr", "-subj", f"/CN={name}")
        if how.get("self_signed"):
            openssl("x509", "-req", "-in", f"{f}.csr", "-signkey", f"{f}.key", "-days", days, "-extfile", extension, "-out", f"{f}.pem")
        else:
            # an hour more, so that the number of whole days is the one in the list
            start, end = (time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + d * 86400 + 3600)) for d in (-30, days))
            openssl("ca", "-batch", "-notext", "-config", folder / "ca.cnf", "-cert", f"{ca}.pem", "-keyfile", f"{ca}.key", "-startdate", start, "-enddate", end, "-in", f"{f}.csr", "-extfile", extension, "-out", f"{f}.pem")
    return f"{ca}.pem"


def context(folder, host, how):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder / f"{host}.pem", folder / f"{host}.key")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if "oldest" in how:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ctx.minimum_version = ssl.TLSVersion[how["oldest"]]
        if "newest" in how:
            ctx.maximum_version = ssl.TLSVersion[how["newest"]]
    if "ciphers" in how:
        ctx.set_ciphers(how["ciphers"])
    return ctx


def answer(connection, ctx, how):
    with contextlib.suppress(OSError, ValueError), connection, ctx.wrap_socket(connection, server_side=True) as s:
        s.settimeout(3)
        if "banner" in how:
            s.sendall(how["banner"])
        elif s.recv(4096):
            hsts = how.get("hsts", "max-age=31536000; includeSubDomains")
            s.sendall(b"HTTP/1.1 200 OK\r\n" + (f"Strict-Transport-Security: {hsts}\r\n".encode() if hsts else b"") + b"Content-Length: 0\r\n\r\n")


def serve(listener, handle):
    while True:
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(connection,), daemon=True).start()


@contextlib.contextmanager
def lab():
    """The servers, and a create_connection that finds them by name on port 443."""
    folder = pathlib.Path(tempfile.mkdtemp(prefix="tlsguard-"))
    ports, listeners, held = {}, [], []
    real = socket.create_connection

    def listen(host, handle):
        listener = socket.create_server(("127.0.0.1", 0))
        ports[host] = listener.getsockname()[1]
        listeners.append(listener)
        threading.Thread(target=serve, args=(listener, handle), daemon=True).start()

    def connect(address, *args, **kwargs):
        host, port = address
        if host not in ports:
            raise ConnectionRefusedError(111, "not a server of the lab")
        return real(("127.0.0.1", ports[host]), *args, **kwargs)

    try:
        authority = certificates(folder)
        for host, (_, _, how) in HOSTS.items():
            ctx = context(folder, host, how)
            listen(host, lambda c, ctx=ctx, how=how: answer(c, ctx, how))
        listen(SILENT, held.append)
        listen(NO_TLS, lambda c: (c.sendall(b"220 hello\r\n"), c.close()))
        with mock.patch.dict(os.environ, {"SSL_CERT_FILE": authority}), mock.patch("socket.create_connection", connect):
            yield
    finally:
        for s in listeners + held:
            s.close()
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    from tlsguard.cli import main
    with lab():
        sys.exit(main(["scan", *HOSTS, SILENT, NO_TLS, "nobody.example", "--timeout", "1", *sys.argv[1:]]))
