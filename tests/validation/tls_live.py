"""Servidor TLS local sintético para los escenarios de M11 (sonda `tls-handshake` real, sin red externa)."""
import contextlib
import functools
import warnings
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path


def _sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


@functools.cache
def pki() -> Path:
    d = Path(tempfile.mkdtemp(prefix="vm-pki-"))
    _sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Test CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-days", "2", cwd=d)
    (d / "ext.cnf").write_text("subjectAltName=IP:127.0.0.1\n")
    _sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=127.0.0.1", cwd=d)
    _sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf", cwd=d)
    _sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "self.key", "-out", "self.pem", "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1", "-days", "2", cwd=d)
    return d


@contextlib.contextmanager
def tls_server(base: Path, *, cert="srv", trust_ca=True, max_version=None, accept_old=False, baseline="TLSv1.2"):
    """Levanta un servidor TLS en 127.0.0.1 y devuelve el parche de referencia (`endpoints`, `tls_baseline`, `ca_bundle`)."""
    d = pki()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / f"{cert}.pem", d / f"{cert}.key")
    if accept_old:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    if max_version:
        ctx.maximum_version = max_version
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with ctx.wrap_socket(c, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    patch = {"endpoints": [{"host": "127.0.0.1", "port": srv.getsockname()[1]}], "tls_baseline": {"min_version": baseline}}
    if trust_ca:
        refs = base / "refs"
        refs.mkdir(parents=True, exist_ok=True)
        shutil.copy(d / "ca.pem", refs / "ca.pem")
        patch["ca_bundle"] = "ca.pem"
    try:
        yield patch
    finally:
        stop.set()
        t.join(2)
        srv.close()


def server_accepts_tls10() -> bool:
    """True si este OpenSSL permite negociar TLS 1.0 con el servidor de prueba (si no, el escenario se omite)."""
    if not shutil.which("openssl"):
        return False
    with tls_server(Path(tempfile.mkdtemp()), accept_old=True) as p:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        c.set_ciphers("DEFAULT:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1
        try:
            with socket.create_connection(("127.0.0.1", p["endpoints"][0]["port"]), timeout=3) as s, c.wrap_socket(s) as w:
                return w.version() == "TLSv1"
        except (ssl.SSLError, OSError, ValueError):
            return False
