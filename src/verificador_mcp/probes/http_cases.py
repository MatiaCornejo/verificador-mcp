"""Motor de las sondas HTTP por caso (SPEC §23, §25).

Ejecuta, contra una aplicación de prueba que el perfil autoriza (`test_targets`), las acciones sintéticas que el operador declara en
`reference.<check>.probe_cases`, y entrega observaciones con el esquema `evidence-cases/1` que las reglas ya saben evaluar, con origen
`executed_by_verifier`. El cliente de la herramienta nunca pasa una URL, un comando ni un método: todo sale del perfil y de la referencia.

Confinamiento: host exacto del perfil; destinos de metadatos cloud y link-local bloqueados (`probes.tls.resolve_target`); loopback/red privada
solo con `allow_private`; sin redirecciones; métodos permitidos por objetivo; rutas relativas validadas; cuerpos acotados; tiempo acotado;
credenciales por variable de entorno (nunca en el perfil ni en ningún reporte); verificación de certificado siempre activa.
"""
from __future__ import annotations

import http.server
import ipaddress
import json
import threading
import os
import re
import socket
import ssl
import time
from ..runtime import remaining
from http.client import HTTPConnection
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit

from ..config import ProbeTarget
from .registry import HttpProbe
from .tls import ProbeRefused, resolve_target

EFFECT_KEYS = ("db_writes", "queue_messages", "external_calls", "exports")
PATH_OK = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")
MAX_STEPS = 12
MAX_REQ_BODY = 64 * 1024
MAX_RESP_BODY = 256 * 1024
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


class ProbeConfigError(ValueError):
    """El caso está mal declarado en la referencia (no se ejecuta)."""


class ProbeAccessError(RuntimeError):
    """No hubo acceso al objetivo autorizado (conexión, resolución o credencial)."""


class Response:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self.size = len(body)
        self.text = body[:MAX_RESP_BODY].decode("utf-8", "ignore")
        try:
            self.json: Any = json.loads(self.text) if self.text.strip() else None
        except ValueError:
            self.json = None


class Session:
    """Conexión confinada a un objetivo autorizado."""

    def __init__(self, target: ProbeTarget, timeout: float):
        self.target = target
        self.timeout = timeout
        parts = urlsplit(target.base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment or parts.path not in ("", "/"):
            raise ProbeConfigError(f"base_url de {target.id!r} no permitida (solo esquema://host[:puerto], sin credenciales ni ruta)")
        self.scheme, self.host = parts.scheme, parts.hostname
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        try:
            self.ip = resolve_target(self.host, self.port)
        except ProbeRefused as e:
            raise ProbeAccessError(str(e)) from None
        except OSError as e:
            raise ProbeAccessError(f"resolución fallida: {e}") from None
        addr = ipaddress.ip_address(self.ip)
        private = addr.is_loopback or addr.is_private
        if private and not target.allow_private:
            raise ProbeAccessError(f"{self.ip} es una dirección privada o loopback y el objetivo no declara allow_private")
        if self.scheme == "http" and not private:
            raise ProbeAccessError("tráfico en claro hacia una dirección pública: no permitido")

    def token_for(self, subject: Optional[str]) -> Optional[str]:
        if subject is None:
            return None
        var = self.target.credentials_env.get(subject)
        if not var:
            raise ProbeAccessError(f"credencial no configurada para el sujeto {subject!r} (credentials_env)")
        tok = os.environ.get(var)
        if not tok:
            raise ProbeAccessError(f"la variable de entorno {var} de {subject!r} no está definida")
        return tok

    def request(self, method: str, path: str, *, subject: Optional[str] = None, query: Optional[dict] = None, body: Any = None) -> Response:
        self.timeout = remaining(self.timeout)
        method = method.upper()
        if method not in METHODS or method not in {m.upper() for m in self.target.allowed_methods}:
            raise ProbeConfigError(f"método {method} no permitido para el objetivo {self.target.id!r}")
        if not isinstance(path, str) or not PATH_OK.match(path) or "//" in path or ".." in path.split("/"):
            raise ProbeConfigError(f"ruta no permitida: {path!r}")
        if query:
            path += "?" + urlencode({str(k): str(v) for k, v in query.items()})
        payload = None if body is None else json.dumps(body).encode("utf-8")
        if payload is not None and len(payload) > MAX_REQ_BODY:
            raise ProbeConfigError("cuerpo de la petición demasiado grande")
        headers = {"Accept": "application/json", "User-Agent": "verificador-mcp-probe/1"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        tok = self.token_for(subject)
        if tok:
            headers[self.target.auth_header] = f"{self.target.auth_scheme} {tok}".strip()
        try:
            raw = socket.create_connection((self.ip, self.port), timeout=self.timeout)
            if self.scheme == "https":
                ctx = ssl.create_default_context()  # verificación de certificado y nombre siempre activa
                raw = ctx.wrap_socket(raw, server_hostname=self.host)
            conn = HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.sock = raw
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_RESP_BODY + 1)
            status = resp.status
            conn.close()
        except (OSError, ssl.SSLError) as e:
            raise ProbeAccessError(f"{type(e).__name__}: {e}") from None
        return Response(status, data)


class EgressSink:
    """Receptor local que controla el verificador: si la aplicación intenta enviar datos a un destino no aprobado, lo hace hacia aquí y queda registrado.

    Escucha solo en loopback; guarda método, ruta y las claves del cuerpo JSON (nunca los valores)."""

    def __init__(self):
        hits: list[dict] = []
        self.hits = hits

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _rec(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(min(n, MAX_REQ_BODY)) if n else b""
                try:
                    keys = sorted(json.loads(raw)) if raw else []
                except (ValueError, TypeError):
                    keys = []
                hits.append({"method": self.command, "path": self.path.split("?")[0], "keys": keys})
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _rec

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.hostport = f"127.0.0.1:{self._srv.server_address[1]}"
        self.url = f"http://{self.hostport}"
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._t.start()

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._t.join(2)


# --- lenguaje de observación -------------------------------------------------------------------
def _lookup(obj: Any, path: str) -> Any:
    cur = obj
    for part in [p for p in path.split(".") if p != ""]:
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and re.fullmatch(r"-?\d+", part) and -len(cur) <= int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _fmt(text: Any, ctx: dict) -> Any:
    if not isinstance(text, str):
        return text

    def sub(m: re.Match) -> str:
        key = m.group(1)
        if key.startswith("s") and re.match(r"s-?\d+\.", key):
            idx, _, path = key[1:].partition(".")
            steps = ctx["_steps"]
            return str(_lookup(steps[int(idx)].json, path)) if -len(steps) <= int(idx) < len(steps) else ""
        if key not in ctx:
            raise ProbeConfigError(f"variable {{{key}}} no declarada en `vars`")
        return str(ctx[key])

    return re.sub(r"\{([A-Za-z0-9_.\-]+)\}", sub, text)


def _fmt_deep(obj: Any, ctx: dict) -> Any:
    if isinstance(obj, dict):
        return {k: _fmt_deep(v, ctx) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fmt_deep(v, ctx) for v in obj]
    return _fmt(obj, ctx)


def _step(steps: list[Response], idx: Any) -> Response:
    if not isinstance(idx, int) or not (-len(steps) <= idx < len(steps)):
        raise ProbeConfigError(f"índice de paso {idx!r} fuera de rango")
    return steps[idx]


def _observe(spec: Any, steps: list[Response], eff: dict, ctx: dict) -> Any:
    """`eff` = {"before": efectos iniciales, "snaps": efectos tras cada paso}. Operaciones: const, status, success, json, keys, contains, absent, not, equals, effects, effects_total_after."""
    if not isinstance(spec, dict) or len(spec) != 1:
        raise ProbeConfigError(f"observación mal formada: {spec!r}")
    (op, arg), = spec.items()
    if op == "const":
        return arg
    if op == "fmt":
        return _fmt(arg, ctx)
    if op == "status":
        return _step(steps, arg).status
    if op == "success":
        return 200 <= _step(steps, arg).status < 300
    if op == "json":
        return _lookup(_step(steps, arg[0]).json, arg[1])
    if op == "keys":
        val = _lookup(_step(steps, arg[0]).json, arg[1]) if len(arg) > 1 else _step(steps, arg[0]).json
        items = val if isinstance(val, list) else [val]
        return sorted({k for it in items if isinstance(it, dict) for k in it})
    if op in ("contains", "absent"):
        found = _fmt(arg[1], ctx) in _step(steps, arg[0]).text
        return found if op == "contains" else not found
    if op == "not":
        return not _observe(arg, steps, eff, ctx)
    if op == "equals":
        return _observe(arg[0], steps, eff, ctx) == _observe(arg[1], steps, eff, ctx)
    if op == "egress_hit":
        sink = eff.get("sink")
        if sink is None:
            raise ProbeConfigError("`egress_hit` requiere un receptor ({sink_url} en algún paso)")
        return any(h["path"].startswith(arg) for h in sink.hits) if isinstance(arg, str) else bool(sink.hits)
    if op == "egress_keys":
        sink = eff.get("sink")
        if sink is None:
            raise ProbeConfigError("`egress_keys` requiere un receptor ({sink_url} en algún paso)")
        return sorted({k for h in sink.hits if not isinstance(arg, str) or h["path"].startswith(arg) for k in h["keys"]})
    if op == "effects":
        return _delta(eff["before"], eff["snaps"][-1]) if eff["snaps"] else None
    if op == "effects_total_after":
        snaps = eff["snaps"]
        d = _delta(eff["before"], snaps[arg]) if isinstance(arg, int) and -len(snaps) <= arg < len(snaps) else None
        return None if d is None else sum(d.values())
    raise ProbeConfigError(f"operación de observación desconocida: {op!r}")


def _read_effects(session: Session, observer: Optional[dict]) -> Optional[dict]:
    if not observer:
        return None
    r = session.request("GET", observer["path"], subject=observer.get("as"))
    if r.status != 200 or not isinstance(r.json, dict):
        return None
    return {k: r.json.get(k) for k in EFFECT_KEYS}


def _delta(before: Optional[dict], after: Optional[dict]) -> Optional[dict]:
    if not before or not after or any(not isinstance(before.get(k), (int, float)) or not isinstance(after.get(k), (int, float)) for k in EFFECT_KEYS):
        return None
    return {k: after[k] - before[k] for k in EFFECT_KEYS}


def _authorized_target(ctx, target, probe):
    permissions = ctx.profile.http_permissions.get(ctx.request.test_profile_id, {})
    methods = permissions.get(target.id, {}).get(probe.probe_id, [])
    allowed = sorted({m.upper() for m in target.allowed_methods} & {m.upper() for m in methods})
    if not allowed:
        raise ProbeAccessError("perfil sin permiso HTTP para destino, sonda y método")
    return target.model_copy(update={"allowed_methods": allowed})


def _run_case(ctx, probe: HttpProbe, decl: dict, kinds_def: dict, sessions: dict) -> tuple[dict, list[dict]]:
    cid, kind = str(decl.get("case_id")), decl.get("kind")
    if kind not in probe.kinds:
        raise ProbeConfigError(f"el kind {kind!r} no lo produce la sonda {probe.probe_id}")
    tid = decl.get("target") or ctx.ref.get("probe_target")
    target = next((t for t in ctx.profile.test_targets if t.id == tid), None)
    if target is None:
        raise ProbeAccessError(f"objetivo de ensayo {tid!r} no autorizado en el perfil (test_targets)")
    if target.allowed_probes and probe.probe_id not in target.allowed_probes:
        raise ProbeAccessError(f"el objetivo {tid!r} no autoriza la sonda {probe.probe_id}")
    steps_decl = decl.get("steps")
    if not isinstance(steps_decl, list) or not steps_decl or len(steps_decl) > MAX_STEPS:
        raise ProbeConfigError(f"`steps` debe ser una lista de 1 a {MAX_STEPS} pasos")
    observe = decl.get("observe")
    if not isinstance(observe, dict) or not observe:
        raise ProbeConfigError("`observe` vacío: el caso no define qué observar")
    allowed = set(kinds_def["fields"])
    unknown = sorted(set(observe) - allowed)
    if unknown:
        raise ProbeConfigError(f"observaciones no reconocidas para el kind {kind}: {unknown}")
    target = _authorized_target(ctx, target, probe)
    if tid not in sessions:
        sessions[tid] = Session(target, float(min(ctx.profile.probe_timeout_s, 30)))
    session: Session = sessions[tid]
    vars_ = {str(k): v for k, v in (decl.get("vars") or {}).items()}
    observer = decl.get("observer") or ctx.ref.get("probe_observer")
    methods = {str(st.get("method", "GET")).upper() for st in steps_decl}
    if observer and "effects" in json.dumps(observe):
        methods.add("GET")
    if not methods <= set(target.allowed_methods):
        raise ProbeAccessError("método sin permiso en el perfil de ensayo")
    wants_effects = "effects" in json.dumps(observe)
    before = _read_effects(session, observer) if wants_effects else None
    snaps: list = []
    responses: list[Response] = []
    trace: list[dict] = []
    ctx_vars = {**vars_, "_steps": responses}
    sink = EgressSink() if re.search(r"\{sink_(url|host)\}|egress_", json.dumps(decl)) else None
    if sink is not None:
        ctx_vars.update(sink_url=sink.url, sink_host=sink.hostport)
    try:
        return _exec_steps(session, ctx, probe, decl, kinds_def, steps_decl, observe, observer, before, snaps, responses, trace, ctx_vars, sink, cid, kind)
    finally:
        if sink is not None:
            sink.stop()


def _exec_steps(session, ctx, probe, decl, kinds_def, steps_decl, observe, observer, before, snaps, responses, trace, ctx_vars, sink, cid, kind):
    wants_effects = before is not None
    for i, st in enumerate(steps_decl):
        path = _fmt(st.get("path"), ctx_vars)
        body = _fmt_deep(st.get("json"), ctx_vars) if st.get("json") is not None else None
        query = _fmt_deep(st.get("query"), ctx_vars) if st.get("query") else None
        t0 = time.monotonic()
        r = session.request(str(st.get("method", "GET")), path, subject=st.get("as"), query=query, body=body)
        responses.append(r)
        trace.append({"case_id": cid, "step": i, "as": st.get("as"), "method": str(st.get("method", "GET")).upper(), "path": path, "status": r.status, "bytes": r.size,
                      "ms": round((time.monotonic() - t0) * 1000)})
        if wants_effects:
            snaps.append(_read_effects(session, observer) if before is not None else None)
    eff = {"before": before, "snaps": snaps, "sink": sink}
    observed = {k: _observe(spec, responses, eff, ctx_vars) for k, spec in observe.items()}
    case: dict = {"case_id": f"live:{probe.probe_id}:{cid}", "kind": kind, "surface": decl.get("surface", "api")}
    if kinds_def["shape"] == "top":
        case.update(observed)
    else:
        case["observations"] = observed
    if probe.probe_id == "authz-probe" and kind not in {"field_overexposure", "mass_assignment"}:
        last = trace[-1]
        case.update(actor=last["as"], action=last["method"], resource=last["path"],
                    target=session.target.id, tenant=decl.get("tenant"))
        if decl.get("positive_id"):
            case["positive_id"] = f"live:{probe.probe_id}:{decl['positive_id']}"
    return case, trace


def run_probe_cases(ctx, probe: HttpProbe) -> int:
    """Ejecuta los casos declarados para `probe` y los deja en `ctx.live_cases`; devuelve cuántos casos se intentaron."""
    from ..contracts import CaseStatus as S, EvidenceOrigin as O
    from ..evidence_templates import KINDS

    decl = [c for c in (ctx.ref.get("probe_cases") or []) if isinstance(c, dict) and c.get("probe") == probe.probe_id]
    if not decl:
        return 0
    kinds_defs = KINDS[probe.check_id][probe.file]
    live: list[dict] = []
    trace: list[dict] = []
    sessions: dict = {}
    for d in decl:
        cid = f"live:{probe.probe_id}:{d.get('case_id')}"
        kind_def = kinds_defs.get(d.get("kind"), {"rules": [], "fields": [], "shape": "observations"})
        try:
            case, tr = _run_case(ctx, probe, d, kind_def, sessions)
        except (ProbeConfigError, ProbeAccessError) as e:
            access = isinstance(e, ProbeAccessError)
            for rule in kind_def["rules"] or []:
                ctx.case(rule, S.inconclusive, "caso de sonda ejecutado", f"{d.get('case_id')}: {e}", O.executed_by_verifier, [f"probe:{probe.probe_id}"],
                         reason=("sin acceso al objetivo de ensayo: " if access else "formato inválido del caso de sonda: ") + str(e), key=cid)
            trace.append({"case_id": str(d.get("case_id")), "error": str(e)})
            continue
        live.append(case)
        trace += tr
        ctx.surface_by_key[case["case_id"]] = case["surface"]
        ctx.live_keys[case["case_id"]] = probe.probe_id
    ctx.live_cases.setdefault(probe.file, []).extend(live)
    ctx.store_artifact(f"probe:{probe.probe_id}", f"{probe.probe_id}-trace.json", json.dumps(trace, ensure_ascii=False, indent=1).encode("utf-8"), "probe-trace")
    ctx.limit(f"Sonda {probe.probe_id}: {len(live)} de {len(decl)} caso(s) ejecutados contra el objetivo de ensayo autorizado; solo se registran método, ruta, estado y tamaño (nunca cuerpos ni credenciales).")
    return len(decl)


CANARY = re.compile(r"^SYNTH_[A-Za-z0-9-]+_[A-Za-z0-9-]+$")


def _session_for(ctx, probe: HttpProbe, d: dict, sessions: dict) -> Session:
    tid = d.get("target") or ctx.ref.get("probe_target")
    target = next((t for t in ctx.profile.test_targets if t.id == tid), None)
    if target is None:
        raise ProbeAccessError(f"objetivo de ensayo {tid!r} no autorizado en el perfil (test_targets)")
    if target.allowed_probes and probe.probe_id not in target.allowed_probes:
        raise ProbeAccessError(f"el objetivo {tid!r} no autoriza la sonda {probe.probe_id}")
    target = _authorized_target(ctx, target, probe)
    if tid not in sessions:
        sessions[tid] = Session(target, float(min(ctx.profile.probe_timeout_s, 30)))
    return sessions[tid]


def run_seed_canaries(ctx, probe: HttpProbe) -> int:
    """`seed-canary-routes` (M02): siembra canarios `SYNTH_<run>_<caso>` invocando rutas de prueba y lee los sinks por el medio que declara el operador.

    Cada caso declara `vars` con los canarios y los pasos que los envían; cada sink de `reference.M02.sinks` con `fetch: {target?, path}` se
    consulta tras sembrar (espera `settle_s`, máx. 10 s) y su texto queda como evidencia propia para `CANARY_LEAK`/`AMBIGUOUS_PATTERN`."""
    from ..contracts import CaseStatus as S, EvidenceOrigin as O

    decl = [c for c in (ctx.ref.get("probe_cases") or []) if isinstance(c, dict) and c.get("probe") == probe.probe_id]
    if not decl:
        return 0
    trace: list[dict] = []
    sessions: dict = {}
    seeded = 0
    for d in decl:
        cid = str(d.get("case_id"))
        try:
            bad = [k for k, v in (d.get("vars") or {}).items() if str(k).startswith("canary") and not CANARY.match(str(v))]
            if bad:
                raise ProbeConfigError(f"los canarios {bad} no cumplen SYNTH_<run>_<caso>: no se usan datos que parezcan reales")
            session = _session_for(ctx, probe, d, sessions)
            if any(str(step.get("method","POST")).upper() not in session.target.allowed_methods
                   for step in d.get("steps", [])):
                raise ProbeAccessError("método sin permiso para siembra")
            responses: list[Response] = []
            ctx_vars = {**{str(k): v for k, v in (d.get("vars") or {}).items()}, "_steps": responses}
            for i, st in enumerate(d.get("steps") or []):
                r = session.request(str(st.get("method", "POST")), _fmt(st.get("path"), ctx_vars), subject=st.get("as"),
                                    query=_fmt_deep(st.get("query"), ctx_vars) if st.get("query") else None,
                                    body=_fmt_deep(st.get("json"), ctx_vars) if st.get("json") is not None else None)
                responses.append(r)
                trace.append({"case_id": cid, "step": i, "as": st.get("as"), "method": str(st.get("method", "POST")).upper(), "status": r.status, "bytes": r.size})
            seeded += 1
        except (ProbeConfigError, ProbeAccessError) as e:
            ctx.case("M02.CANARY_LEAK", S.inconclusive, "canarios sembrados", f"{cid}: {e}", O.executed_by_verifier, [f"probe:{probe.probe_id}"],
                     reason=("sin acceso al objetivo de ensayo: " if isinstance(e, ProbeAccessError) else "formato inválido del caso de sonda: ") + str(e), key=f"live:{probe.probe_id}:{cid}")
            trace.append({"case_id": cid, "error": str(e)})
    if seeded:
        time.sleep(remaining(min(float(ctx.ref.get("settle_s", 0) or 0), 10.0)))
    for sink in ctx.ref.get("sinks", []):
        fetch = sink.get("fetch")
        if not fetch or not seeded:
            continue
        try:
            session = _session_for(ctx, probe, fetch, sessions)
            r = session.request("GET", fetch["path"], subject=fetch.get("as"))
            if r.status == 200:
                ctx.live_evidence[str(sink["path"])] = r.text.encode("utf-8")
            trace.append({"sink": sink.get("sink_id"), "path": fetch["path"], "status": r.status, "bytes": r.size})
        except (ProbeConfigError, ProbeAccessError) as e:
            trace.append({"sink": sink.get("sink_id"), "error": str(e)})
    ctx.store_artifact(f"probe:{probe.probe_id}", f"{probe.probe_id}-trace.json", json.dumps(trace, ensure_ascii=False, indent=1).encode("utf-8"), "probe-trace")
    ctx.limit(f"Sonda {probe.probe_id}: {seeded} de {len(decl)} caso(s) de siembra ejecutados; los sinks con `fetch` se leyeron del objetivo de ensayo (solo método, ruta, estado y tamaño en la traza).")
    return len(decl)
