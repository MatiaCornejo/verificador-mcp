"""Confinamiento del motor de sondas HTTP (SPEC §23): solo el host del perfil, sin metadatos, sin redirecciones, sin credenciales en claro."""
import http.server
import threading

import pytest

from verificador_mcp.config import ProbeTarget
from verificador_mcp.probes.http_cases import ProbeAccessError, ProbeConfigError, Session


def target(url, **kw):
    return ProbeTarget(id="t", base_url=url, **{"allow_private": True, **kw})


class Redirector(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Redirector.seen.append(self.path)
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture()
def redirect_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("url", ["ftp://127.0.0.1", "http://user:pw@127.0.0.1:8000", "http://127.0.0.1:8000/api", "http://127.0.0.1:8000?x=1", "127.0.0.1"])
def test_base_url_must_be_a_bare_origin(url):
    with pytest.raises(ProbeConfigError):
        Session(target(url), 2)


def test_cloud_metadata_and_link_local_are_refused_even_with_allow_private():
    with pytest.raises(ProbeAccessError):
        Session(target("http://169.254.169.254"), 2)


def test_private_target_needs_allow_private():
    with pytest.raises(ProbeAccessError, match="allow_private"):
        Session(target("http://127.0.0.1:9", allow_private=False), 2)


def test_cleartext_to_a_public_address_is_refused():
    with pytest.raises(ProbeAccessError, match="claro"):
        Session(target("http://93.184.216.34"), 2)


@pytest.mark.parametrize("method,path", [("TRACE", "/x"), ("GET", "http://evil.test/x"), ("GET", "//evil.test/x"), ("GET", "/a/../b"), ("GET", "x"), ("GET", "/a b")])
def test_requests_are_confined_to_relative_paths_and_allowed_methods(method, path):
    s = Session(target("http://127.0.0.1:9"), 2)
    with pytest.raises(ProbeConfigError):
        s.request(method, path)


def test_method_not_allowed_by_the_target_is_refused():
    s = Session(target("http://127.0.0.1:9", allowed_methods=["GET"]), 2)
    with pytest.raises(ProbeConfigError):
        s.request("DELETE", "/x")


def test_credentials_come_from_the_environment_never_from_the_profile(monkeypatch):
    s = Session(target("http://127.0.0.1:9", credentials_env={"alice": "VM_UNDEFINED_VAR"}), 2)
    monkeypatch.delenv("VM_UNDEFINED_VAR", raising=False)
    with pytest.raises(ProbeAccessError, match="no está definida"):
        s.request("GET", "/x", subject="alice")
    with pytest.raises(ProbeAccessError, match="no configurada"):
        s.request("GET", "/x", subject="otro")


def test_redirects_are_not_followed(redirect_server):
    s = Session(target(redirect_server), 2)
    r = s.request("GET", "/a")
    assert r.status == 302 and Redirector.seen == ["/a"]  # la redirección a metadatos no se sigue
