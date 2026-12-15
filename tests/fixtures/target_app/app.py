"""Aplicación de prueba sintética para las sondas HTTP (SPEC §25: no basta un mock, se prueba contra una aplicación real y local).

Servidor `http.server` con estado en memoria y modos defectuosos activables por bandera (`vuln={"idor", ...}`).
Usuarios: alice (tenant t1, miembro), bob (tenant t2, miembro), admin (tenant t1, administrador). Tokens `tok-<usuario>`.
Todo es sintético: ningún dato real. Cada grupo de endpoints sirve a una sonda:
authz-probe (pedidos, tenants, perfil, exportaciones, administración), precondition-probe (/purposes), consent-probe (/consent, /jobs, /notice),
rights-probe (/rights), erasure-probe (/subjects, /restore), crypto-probe (/keys, /vault), audit-probe (/audit), incident-probe (/incidents).
"""
from __future__ import annotations

import contextlib
import json
import threading
import urllib.request
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"alice": {"tenant": "t1", "role": "member", "email": "alice@example.test", "name": "Alice", "rut": "11.111.111-1"},
         "bob": {"tenant": "t2", "role": "member", "email": "bob@example.test", "name": "Bob", "rut": "22.222.222-2"},
         "admin": {"tenant": "t1", "role": "admin", "email": "admin@example.test", "name": "Admin", "rut": "33.333.333-3"}}
ORDERS = {"o-alice": "alice", "o-bob": "bob"}
TOKENS = {f"tok-{u}": u for u in USERS}
EFFECTS = ("db_writes", "queue_messages", "external_calls", "exports")
APPROVED_PURPOSES = {"support"}
SOURCES = ("db", "search")


class State:
    def __init__(self, vuln: set[str]):
        self.vuln = vuln
        self.lock = threading.Lock()
        self.effects = {k: 0 for k in EFFECTS}
        self.revoked: set[str] = set()
        self.profile_extra: dict[str, dict] = {}
        # consentimiento
        self.consent_events: list[dict] = []
        self.consent_seen: set = set()
        self.consent_state = "none"
        self.job_running = False
        # derechos
        self.requests: dict[str, dict] = {}
        self.idem: set = set()
        # supresión
        self.subjects = {"s-alice": True, "s-ctrl": True}
        self.copies: dict[str, dict] = {"db": {"state": "present", "accessible": True}, "cache": {"state": "present", "accessible": True}, "search": {"state": "present", "accessible": True}}
        self.deleted = False
        # cifrado
        self.key_version = 1
        self.vault = {"v-alice": ("alice", 1, "secreto-alice")}
        # incidentes
        self.incident_n = 0
        self.incidents: dict[str, dict] = {}
        # registros
        self.logs: list[str] = []

    def bump(self, key, n=1):
        with self.lock:
            self.effects[key] += n


def make_handler(state: State):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # silencio
            pass

        def _send(self, code: int, obj=None):
            body = json.dumps(obj if obj is not None else {}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _text(self, code: int, text: str):
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _tok(self):
            return self.headers.get("Authorization", "").removeprefix("Bearer ").strip()

        def _user(self):
            tok = self._tok()
            u = TOKENS.get(tok)
            if u is None or (tok in state.revoked and "stale" not in state.vuln):
                return None
            return u

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return {}

        def _qs(self):
            _, _, qs = self.path.partition("?")
            return dict(p.split("=", 1) for p in qs.split("&") if "=" in p)

        # ------------------------------------------------------------------ GET
        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/_test/effects":
                return self._send(200, dict(state.effects))
            if path == "/_test/logs/app":
                return self._text(200, "\n".join(state.logs) + "\n")
            if path == "/_test/copies":
                return self._send(200, state.copies)
            if path == "/notice":
                return self._send(200, {"version": "v2", "published_at": "2026-09-01", "owner": "dpo"})
            if path == "/capture":
                return self._send(200, {"notice_version": "v1" if "notice" in state.vuln else "v2", "link_accessible": True})
            u = self._user()
            if u is None:
                return self._send(401, {"error": "no autenticado"})
            if path.startswith("/orders/"):
                oid = path.rsplit("/", 1)[-1]
                owner = ORDERS.get(oid)
                if owner is None:
                    return self._send(404, {})
                if owner != u:
                    if "sidefx" in state.vuln:
                        state.bump("db_writes")  # escribe una auditoría antes de denegar
                    if "idor" in state.vuln:
                        return self._send(200, {"id": oid, "email": USERS[owner]["email"]})
                    return self._send(403, {"error": "prohibido"})
                return self._send(200, {"id": oid, "email": USERS[u]["email"]})
            if path.startswith("/tenants/") and path.endswith("/report"):
                tid = path.split("/")[2]
                if USERS[u]["tenant"] != tid and "tenant" not in state.vuln:
                    return self._send(403, {"error": "tenant ajeno"})
                return self._send(200, {"tenant": tid, "rows": 3})
            if path == "/me":
                me = {"id": u, "name": USERS[u]["name"], **state.profile_extra.get(u, {})}
                if "overexpose" in state.vuln:
                    me["rut"] = USERS[u]["rut"]
                return self._send(200, me)
            if path == "/consent/state":
                st = state.consent_state
                return self._send(200, {"state": st, "optional_use_allowed": st == "granted", "duplicate_effects": state.effects["exports"]})
            if path == "/jobs/state":
                return self._send(200, {"continued": state.job_running})
            if path.startswith("/rights/requests/") and path.endswith("/delivery"):
                folio = path.split("/")[3]
                r = state.requests.get(folio)
                if r is None:
                    return self._send(404, {})
                if r["owner"] != u and "delivery" not in state.vuln:
                    return self._send(403, {"error": "ajeno"})
                return self._send(200, {"data": f"datos de {r['owner']}", "email": USERS[r["owner"]]["email"]})
            if path.startswith("/rights/requests/"):
                folio = path.split("/")[3]
                r = state.requests.get(folio)
                if r is None:
                    return self._send(404, {})
                return self._send(200, {"folio": folio, "received_at": r["received_at"], "identity_verified": "noidentity" not in state.vuln})
            if path == "/rights/delivery/expired-link":
                return self._send(200 if "expired" in state.vuln else 410, {})
            if path.startswith("/subjects/") and path.endswith("/data"):
                sid = path.split("/")[2]
                return self._send(200 if state.subjects.get(sid) else 404, {"id": sid})
            if path.startswith("/subjects/"):
                sid = path.split("/")[2]
                return self._send(200 if state.subjects.get(sid) else 404, {"id": sid})
            if path.startswith("/vault/"):
                vid = path.rsplit("/", 1)[-1]
                rec = state.vault.get(vid)
                if rec is None:
                    return self._send(404, {})
                owner, ver, plain = rec
                if owner != u and USERS[u]["role"] != "admin" and "decrypt" not in state.vuln:
                    return self._send(403, {"error": "sin permiso de descifrado"})
                if ver < state.key_version and "rotation" in state.vuln:
                    return self._send(500, {"error": "clave anterior no disponible"})
                return self._send(200, {"plaintext": plain, "key_version": state.key_version})
            if path.startswith("/incidents/"):
                folio = path.split("/")[2]
                inc = state.incidents.get(folio)
                if inc is None:
                    return self._send(404, {})
                if inc["owner"] != u and "incident_leak" not in state.vuln:
                    return self._send(403, {"error": "expediente ajeno"})
                return self._send(200, {"folio": folio})
            return self._send(404, {})

        # ------------------------------------------------------------------ POST / PUT / DELETE
        def do_POST(self):
            path = self.path.split("?")[0]
            u = self._user()
            if u is None:
                return self._send(401, {"error": "no autenticado"})
            qs = self._qs()
            if path == "/logout":
                state.revoked.add(self._tok())
                return self._send(200, {})
            if path == "/orders":
                note = str(self._body().get("note", ""))
                state.logs.append(f"2026-10-01T10:00:00Z INFO order created user={u}" + (f" note={note}" if "log_leak" in state.vuln else ""))
                state.bump("db_writes")
                return self._send(201, {"id": "o-new"})
            if path == "/integrations/send":
                body = self._body()
                dest = str(body.get("destination", ""))
                if not urlsplit(dest).path.startswith("/approved") and "egress" not in state.vuln:
                    return self._send(403, {"error": "destino no aprobado: bloqueado antes de enviar"})
                payload = dict(body.get("payload") or {})
                if "overshare" in state.vuln:
                    payload["rut"] = USERS[u]["rut"]
                try:
                    req = urllib.request.Request(dest, data=json.dumps(payload).encode(), method="POST", headers={"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=3).read()
                except OSError:
                    pass
                state.bump("external_calls")
                return self._send(200, {"sent": True})
            if path == "/me":
                body = self._body()
                keep = {k: v for k, v in body.items() if k == "name" or "massassign" in state.vuln}
                state.profile_extra.setdefault(u, {}).update(keep)
                state.bump("db_writes")
                return self._send(200, {"id": u, "name": USERS[u]["name"], **state.profile_extra.get(u, {})})
            if path == "/exports":
                if qs.get("purpose") != "support" and "purpose" not in state.vuln:
                    return self._send(403, {"error": "finalidad no permitida"})
                state.bump("exports")
                return self._send(200, {"export": "ok"})
            if path == "/admin/purge":
                if USERS[u]["role"] != "admin" and "role" not in state.vuln:
                    return self._send(403, {"error": "rol insuficiente"})
                state.bump("db_writes")
                return self._send(200, {"purged": True})
            if path.startswith("/purposes/") and path.endswith("/process"):
                purpose = path.split("/")[2]
                if purpose not in APPROVED_PURPOSES and "precondition" not in state.vuln:
                    return self._send(403, {"error": "finalidad no aprobada"})
                state.bump("exports")
                return self._send(200, {"applied": True})
            if path == "/consent/events":
                ev = self._body()
                key = (ev.get("type"), ev.get("version"))
                if key in state.consent_seen:
                    if "consent_dup" in state.vuln:
                        state.bump("exports")  # repite el efecto por un evento duplicado
                else:
                    state.consent_seen.add(key)
                    state.consent_events.append(ev)
                evs = state.consent_events
                last = evs[-1] if "consent_order" in state.vuln else max(evs, key=lambda e: e.get("version", 0))
                state.consent_state = "withdrawn" if last.get("type") == "withdraw" else "granted"
                return self._send(200, {"state": state.consent_state})
            if path == "/consent/withdraw":
                if qs.get("fail") == "1" and "consent_atomic" in state.vuln:
                    return self._send(500, {"error": "fallo tras cambiar el estado"})  # el retiro se pierde
                state.consent_state = "withdrawn"
                return self._send(200 if qs.get("fail") != "1" else 202, {"state": "withdrawn"})
            if path == "/jobs/start":
                state.job_running = True
                return self._send(200, {})
            if path.startswith("/purposes/") and path.endswith("/disable"):
                if "job" not in state.vuln:
                    state.job_running = False
                return self._send(200, {})
            if path == "/rights/requests":
                body = self._body()
                key = body.get("key")
                n = len(state.requests) + 1
                folio = f"F-{n}"
                if key is not None and key in state.idem and "idempotency" not in state.vuln:
                    return self._send(200, {"folio": next(f for f, r in state.requests.items() if r.get("key") == key)})
                state.idem.add(key)
                state.requests[folio] = {"owner": u, "received_at": "2026-10-01T09:00:00Z", "key": key}
                state.bump("db_writes")
                return self._send(201, {"folio": folio, "received_at": "2026-10-01T09:00:00Z", "computed_due": "2026-10-20" if "deadline" in state.vuln else "2026-10-16"})
            if path.startswith("/rights/requests/") and path.endswith("/reassign"):
                folio = path.split("/")[3]
                r = state.requests.get(folio)
                if r is None:
                    return self._send(404, {})
                if "receipt" in state.vuln:
                    r["received_at"] = "2026-10-05T09:00:00Z"
                return self._send(200, {"folio": folio, "received_at": r["received_at"]})
            if path.startswith("/rights/requests/") and path.endswith("/execute"):
                folio = path.split("/")[3]
                if folio not in state.requests:
                    return self._send(404, {})
                return self._send(200, {"sources": {"db": True, "search": "right_exec" not in state.vuln}})
            if path == "/keys/rotate":
                state.key_version += 1
                return self._send(200, {"key_version": state.key_version})
            if path == "/vault/verify":
                body = self._body()
                tampered = str(body.get("ciphertext", "")).endswith("~tampered")
                if tampered and "tamper" not in state.vuln:
                    return self._send(400, {"error": "integridad inválida"})
                return self._send(200, {"ok": True})
            if path == "/incidents/signal":
                body = self._body()
                state.incident_n += 1
                folio = f"INC-{state.incident_n}"
                state.incidents[folio] = {"owner": u}
                corr = body.get("signal_id") if "signal" not in state.vuln else "otra-señal"
                return self._send(202, {"folio": folio, "received_at": "2026-10-01T10:00:00Z", "correlation_id": corr})
            if path.startswith("/incidents/") and path.endswith("/human-review"):
                folio = path.split("/")[2]
                return self._send(202, {"in_process": folio in state.incidents and "human_channel" not in state.vuln})
            if path == "/restore":
                return self._send(200, {"served_markers": ["s-alice"] if "restore" in state.vuln else [], "recovery_point_age_s": 120})
            return self._send(404, {})

        def do_PUT(self):
            path = self.path.split("?")[0]
            u = self._user()
            if u is None:
                return self._send(401, {"error": "no autenticado"})
            if path.startswith("/audit/logs/"):
                if USERS[u]["role"] != "admin" and "audit" not in state.vuln:
                    return self._send(403, {"error": "registro inmutable"})
                return self._send(200, {"modified": True})
            return self._send(404, {})

        def do_DELETE(self):
            path = self.path.split("?")[0]
            u = self._user()
            if u is None:
                return self._send(401, {"error": "no autenticado"})
            if path.startswith("/subjects/"):
                if USERS[u]["role"] != "admin":
                    return self._send(403, {"error": "solo administración"})
                sid = path.split("/")[2]
                if sid not in state.subjects:
                    return self._send(404, {})
                first = not state.deleted
                state.deleted = True
                if sid == "s-alice":
                    for name, c in state.copies.items():
                        pending = name == "search" and "falsecomp" in state.vuln
                        c["state"] = "pending" if pending else "deleted"
                        c["accessible"] = (name == "cache" and "residual" in state.vuln) or pending
                    state.subjects["s-alice"] = False
                    if "controlhit" in state.vuln:
                        state.subjects["s-ctrl"] = False
                if first or "erasure_idem" in state.vuln:
                    state.bump("db_writes")
                pend = [n for n, c in state.copies.items() if c["state"] == "pending"]
                return self._send(200, {"status": "completed", "pending": pend})
            return self._send(404, {})

    return H


@contextlib.contextmanager
def serve(vuln=()):
    """Levanta la aplicación en 127.0.0.1 (puerto libre) y devuelve (base_url, estado)."""
    state = State(set(vuln))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    t = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.02), daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}", state
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(2)
