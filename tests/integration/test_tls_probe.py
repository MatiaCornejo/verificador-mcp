"""Sonda TLS real contra un target sintético local (SPEC §25: no basta un mock)."""
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from helpers import make_target, write
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import TechnicalResult as R
from verificador_mcp.probes.tls import ProbeRefused, probe_tls, resolve_target
from verificador_mcp.runner import run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Test CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-days", "2", cwd=d)
    (d / "ext.cnf").write_text("subjectAltName=IP:127.0.0.1\n")
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=127.0.0.1", cwd=d)
    sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext.cnf", cwd=d)
    # certificado autofirmado (otra CA no confiable)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "self.key", "-out", "self.pem", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-days", "2", cwd=d)
    return d


def serve(cert, key, max_version=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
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
    return srv, stop, t


def shutdown(srv, stop, t):
    stop.set()
    t.join(2)
    srv.close()


def test_valid_certificate_and_version(pki):
    srv, stop, t = serve(pki / "srv.pem", pki / "srv.key")
    try:
        r = probe_tls("127.0.0.1", srv.getsockname()[1], cafile=pki / "ca.pem")
        assert r["ok"] and r["version"] in ("TLSv1.2", "TLSv1.3")
    finally:
        shutdown(srv, stop, t)


def test_untrusted_cert_is_rejected_never_verify_false(pki):
    srv, stop, t = serve(pki / "self.pem", pki / "self.key")
    try:
        r = probe_tls("127.0.0.1", srv.getsockname()[1])
        assert not r["ok"] and r["error_kind"] == "certificate"
    finally:
        shutdown(srv, stop, t)


def test_metadata_ip_refused():
    with pytest.raises(ProbeRefused):
        resolve_target("169.254.169.254", 80)
    assert probe_tls("169.254.169.254", 80)["error_kind"] == "refused"


def run_m11(tmp_path, pki, port, min_version, with_ca=True):
    ref = {"M11": {"endpoints": [{"host": "127.0.0.1", "port": port}], "tls_baseline": {"min_version": min_version}, **({"ca_bundle": "ca.pem"} if with_ca else {})}}
    p, r = make_target(tmp_path, app={"a.py": "x = 1\n"}, reference=ref, active_tests=True, test_profiles=["tp1"],
                       evidence={"crypto-cases.json": {"envelope": "evidence-cases/1", "check_id": "M11", "artifact_revision": "release-12", "scope_id": "scope1", "cases": []}})
    (p.reference_root / "ca.pem").write_bytes((pki / "ca.pem").read_bytes())
    return run_check(p, r, "M11", CAT)


def test_m11_executes_real_probe_and_marks_origin(tmp_path, pki):
    srv, stop, t = serve(pki / "srv.pem", pki / "srv.key")
    try:
        res, cases, _ = run_m11(tmp_path, pki, srv.getsockname()[1], "TLSv1.2")
    finally:
        shutdown(srv, stop, t)
    probe = [c for c in cases if c.origin.value == "executed_by_verifier"]
    assert probe and all(c.status.value == "passed" for c in probe)
    assert res.evidence_origin.value in ("mixed", "executed_by_verifier")
    # rotación/descifrado/alteración no tienen sonda: quedan no ejecutadas, nunca pass
    assert res.technical_result is not R.pass_ and res.coverage.not_executed >= 1


def test_m11_untrusted_ca_fails(tmp_path, pki):
    srv, stop, t = serve(pki / "srv.pem", pki / "srv.key")
    try:
        res, _, _ = run_m11(tmp_path, pki, srv.getsockname()[1], "TLSv1.2", with_ca=False)
    finally:
        shutdown(srv, stop, t)
    assert res.technical_result is R.fail and any(f.rule_id == "M11.CERTIFICATE_INVALID" for f in res.findings)


def test_m11_old_tls_version_fails_baseline(tmp_path, pki):
    srv, stop, t = serve(pki / "srv.pem", pki / "srv.key", max_version=ssl.TLSVersion.TLSv1_2)
    try:
        res, _, _ = run_m11(tmp_path, pki, srv.getsockname()[1], "TLSv1.3")
    finally:
        shutdown(srv, stop, t)
    assert any(f.rule_id == "M11.TLS_BASELINE_FAILED" for f in res.findings)
