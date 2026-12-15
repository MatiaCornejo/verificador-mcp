"""Marco de validación por módulo: escenarios con evidencia real, resultado observado y contraste con el SPEC.

Un escenario fija el comportamiento ACTUAL de la herramienta (`expect_*`) y declara si ese comportamiento
cumple lo que exige el SPEC (`conforms`). Si no cumple, es una brecha documentada (`gap`, `severity`): el test
pasa mientras la brecha exista y falla cuando cambie, para obligar a actualizar el expediente.
El mismo registro alimenta `scripts/gen_validacion.py` (docs/validacion/<módulo>.md).
"""
from __future__ import annotations

import contextlib
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from helpers import make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.card import run_card
from verificador_mcp.contracts import CardRequest, ControlRequest
from verificador_mcp.control import run_control
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
SEVERITIES = ("crítica", "mayor", "menor")
MIN_E = 75  # cobertura mínima de exigencias del SPEC (E%) que debe tener cada módulo
SEVERITY_WEIGHT = {"crítica": 5, "mayor": 3, "menor": 1}  # índice ponderado: métrica interna, no normativa
KINDS = ("correcto", "defectuoso", "ausente", "límite")
THEMES = ("vacuo", "sonda", "patrones", "capacidad", "declarado", "consistencia")


@dataclass(frozen=True)
class Scenario:
    sid: str
    title: str
    kind: str                      # correcto | defectuoso | ausente | límite
    req: str                       # id de la exigencia del SPEC que contrasta
    spec_expected: str             # qué debería ocurrir según el SPEC
    # --- entradas (todo sintético) ---
    code: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)
    reference: dict = field(default_factory=dict)      # contenido de reference[check_id]
    top_reference: dict = field(default_factory=dict)  # claves de primer nivel de la referencia
    active_tests: bool = False
    # --- comportamiento observado que se fija ---
    expect_result: str = ""        # pass | fail | review_required | inconclusive | unsupported
    expect_cases: tuple = ()       # ((rule_id, status), ...) deben existir
    expect_no: tuple = ()          # ((rule_id, status), ...) no deben existir
    expect_origins: tuple = ()     # ((rule_id, origin), ...) debe existir un caso de esa regla con ese origen
    bind_lists: bool = True
    expect_limits: tuple = ()      # subcadenas que deben aparecer en limitations
    expect_no_limits: tuple = ()   # subcadenas que no deben aparecer en limitations
    forbid_in_report: tuple = ()   # cadenas que no pueden aparecer en ningún archivo del reporte
    # --- contraste con el SPEC ---
    conforms: bool = True
    gap: str = ""                  # si no conforma: qué falta
    severity: str = ""             # crítica | mayor | menor
    theme: str = ""                # vacuo | sonda | patrones | capacidad | declarado | consistencia (patrón transversal de la brecha)
    showcase: bool = False         # ejemplo trabajado del consolidado (incluye el result.json real)
    # --- objetivo vivo (p. ej. servidor TLS local sintético): `live(base)` es un gestor de contexto que devuelve un parche de la referencia ---
    live: Optional[Callable] = None
    live_note: str = ""
    requires: tuple = ()           # ejecutables necesarios (el test se omite si faltan)
    # --- propagación al control y a la ficha (se ejecutan sobre el mismo objetivo) ---
    expect_controls: tuple = ()    # ((control_id, technical_result), ...)
    expect_points: tuple = ()      # ((card_id, point_id, technical_result), ...)


@dataclass(frozen=True)
class Requirement:
    rid: str
    spec_ref: str
    text: str
    rules: tuple = ()


@dataclass
class Outcome:
    result: str
    human: str
    legal: str
    cases: list                    # (rule_id, status, origin, observed, evidence_ids, reason_code)
    limitations: list
    coverage: dict
    report_text: str
    control_refs: list = field(default_factory=list)   # (rule_id, [controles])
    standard_refs: list = field(default_factory=list)  # (rule_id, [estándares])
    result_json: str = ""
    cases_json: str = ""
    controls: dict = field(default_factory=dict)   # control_id -> technical_result
    points: dict = field(default_factory=dict)     # point_id -> technical_result


def execute(s: Scenario, check_id: str, base: Optional[Path] = None) -> Outcome:
    own = None
    if base is None:
        own = tempfile.TemporaryDirectory()
        base = Path(own.name)
    try:
        cm = s.live(base) if s.live else contextlib.nullcontext({})
        with cm as patch:
            patch = dict(patch or {})
            targets = patch.pop("_test_targets", ())
            runners = patch.pop("_runners_dir", None)
            ref = {check_id: {**s.reference, **patch}}
            ref.update(s.top_reference)
            profiles = ("tp1",) if s.active_tests else ()
            profile, req = make_target(base, bind_lists=s.bind_lists, app=s.code, evidence=s.evidence, reference=ref,
                                       active_tests=s.active_tests, test_profiles=profiles, test_targets=targets, runners_dir=runners)
            res, cases, _ = run_check(profile, req, check_id, CAT)
            return _collect(s, profile, req, res, cases)
    finally:
        if own:
            own.cleanup()


def _collect(s: Scenario, profile, req, res, cases) -> Outcome:
    out = profile.reports_root / res.report_id
    ctl, pts = {}, {}
    for cid, _ in s.expect_controls:
        cres, _p = run_control(profile, ControlRequest(**req.model_dump(), control_id=cid), CAT)
        ctl[cid] = cres.technical_result.value
    for card, pid, _ in s.expect_points:
        kres, _p = run_card(profile, CardRequest(**req.model_dump(), card_id=card, point_ids=[pid]), CAT)
        pts[pid] = next(p.technical_result.value for p in kres.point_results if p.point_id == pid)
    text = "\n".join(f.read_text(errors="ignore") for f in sorted(out.rglob("*")) if f.is_file())
    seen, ctrl, std = set(), [], []
    for f in res.findings:
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        ctrl.append((f.rule_id, list(f.control_refs)))
        std.append((f.rule_id, list(f.standard_refs)))
    return Outcome(
        result=res.technical_result.value,
        human=res.human_review_status.value,
        legal=str(res.legal_conclusion.value if hasattr(res.legal_conclusion, "value") else res.legal_conclusion),
        cases=[(c.rule_id, c.status.value, c.origin.value, c.observed, list(c.evidence_ids),
                c.reason_code.value if c.reason_code else None) for c in cases],
        limitations=list(res.limitations),
        coverage=res.coverage.model_dump(),
        report_text=text,
        control_refs=ctrl,
        standard_refs=std,
        result_json=(out / "result.json").read_text(errors="ignore"),
        cases_json=(out / "cases.json").read_text(errors="ignore"),
        controls=ctl,
        points=pts,
    )


def mismatches(s: Scenario, o: Outcome) -> list[str]:
    """Diferencias entre lo fijado en el escenario y lo observado; vacío = el escenario sigue vigente."""
    bad: list[str] = []
    if o.result != s.expect_result:
        bad.append(f"resultado {o.result!r} != esperado {s.expect_result!r}")
    have = {(c[0], c[1]) for c in o.cases}
    for pair in s.expect_cases:
        if tuple(pair) not in have:
            bad.append(f"falta caso {pair}")
    for pair in s.expect_no:
        if tuple(pair) in have:
            bad.append(f"no debía haber caso {pair}")
    have_o = {(c[0], c[2]) for c in o.cases}
    for pair in s.expect_origins:
        if tuple(pair) not in have_o:
            bad.append(f"falta caso con origen {pair}")
    for frag in s.expect_limits:
        if not any(frag in lim for lim in o.limitations):
            bad.append(f"limitación no declarada: {frag!r}")
    for frag in s.expect_no_limits:
        if any(frag in lim for lim in o.limitations):
            bad.append(f"limitación que no debía declararse: {frag!r}")
    for frag in s.forbid_in_report:
        if frag in o.report_text:
            bad.append(f"el reporte contiene un valor prohibido ({frag[:12]}…)")
    for cid, want in s.expect_controls:
        if o.controls.get(cid) != want:
            bad.append(f"control {cid}: {o.controls.get(cid)!r} != {want!r}")
    for _card, pid, want in s.expect_points:
        if o.points.get(pid) != want:
            bad.append(f"punto {pid}: {o.points.get(pid)!r} != {want!r}")
    cov = o.coverage
    if cov["planned"] != cov["executed"] + cov["not_executed"]:
        bad.append(f"contadores incoherentes: {cov}")
    if o.legal != "not_determined":
        bad.append(f"legal_conclusion={o.legal!r}")
    if o.result == "pass" and not any(c[1] == "passed" for c in o.cases):
        bad.append("pass sin ningún caso aprobado")
    return bad


def validate_registry(scenarios: list[Scenario], reqs: list[Requirement]) -> list[str]:
    errs, seen = [], set()
    rids = {r.rid for r in reqs}
    for s in scenarios:
        if s.sid in seen:
            errs.append(f"{s.sid} duplicado")
        seen.add(s.sid)
        if s.req not in rids:
            errs.append(f"{s.sid}: exigencia {s.req!r} no declarada")
        if s.kind not in KINDS:
            errs.append(f"{s.sid}: kind inválido")
        if s.conforms and (s.gap or s.severity):
            errs.append(f"{s.sid}: conforme pero declara brecha")
        if not s.conforms and (not s.gap or s.severity not in SEVERITIES):
            errs.append(f"{s.sid}: brecha sin descripción o severidad")
        if not s.conforms and s.theme not in THEMES:
            errs.append(f"{s.sid}: brecha sin tema transversal válido")
        if not s.expect_result:
            errs.append(f"{s.sid}: sin expect_result")
    for r in reqs:
        if not any(s.req == r.rid for s in scenarios):
            errs.append(f"exigencia {r.rid} sin escenarios")
    return errs


def describe(o: Outcome) -> str:
    """Resumen corto de lo observado, para calibrar escenarios cuando una expectativa falla."""
    from collections import Counter

    c = Counter((r, st) for r, st, *_ in o.cases)
    cases = "; ".join(f"{r}={st}" + (f"x{n}" if n > 1 else "") for (r, st), n in sorted(c.items()))
    lims = " | ".join(x[:70] for x in o.limitations if "artifact_digest" not in x and "cobertura total" not in x)
    return f"result={o.result} cases=[{cases}] limits=[{lims}]"


def ev_cases(check_id: str, cases: list, **extra) -> dict:
    """Evidencia dinámica sintética `evidence-cases/1` (siempre `provided_report`)."""
    from helpers import envelope

    return envelope(check_id, cases, **extra)


CLASSES = ("observa", "ejecuta", "aportada, sonda disponible", "aportada, sonda ausente", "aportada", "sin escenario")


def _rule_class(rule, rule_origins: dict, probes: set) -> str:
    """Clase de una regla según el origen de los casos que sus escenarios realmente producen."""
    seen = rule_origins.get(rule.rule_id, set())
    if "static_inspection" in seen:
        return "observa"
    if "executed_by_verifier" in seen:
        return "ejecuta"
    if "provided_report" in seen:
        if rule.probe_id:
            return "aportada, sonda disponible" if rule.probe_id in probes else "aportada, sonda ausente"
        return "aportada"
    return "sin escenario"


def metrics(rules, scenarios: list, reqs: list, outcomes: dict) -> dict:
    """E% (exigencias), R% (reglas) e índice ponderado por severidad; todo derivado de los escenarios."""
    from verificador_mcp.probes import IMPLEMENTED_PROBES

    by_req: dict = {}
    for s in scenarios:
        by_req.setdefault(s.req, []).append(s)
    pts = {"cubierta en lo examinado": 1.0, "parcial": 0.5, "no cubierta": 0.0}
    e_pct = 100 * sum(pts[req_status(by_req[r.rid])] for r in reqs) / len(reqs)
    origins: dict = {}
    for s in scenarios:
        for rule, status, origin, *_ in outcomes[s.sid].cases:
            if status in ("passed", "failed", "review_required"):  # un caso sin conclusión no demuestra que el verificador evalúe la regla
                origins.setdefault(rule, set()).add(origin)
    classes = {r.rule_id: _rule_class(r, origins, set(IMPLEMENTED_PROBES)) for r in rules}
    counts = {k: sum(1 for v in classes.values() if v == k) for k in CLASSES}
    r_pct = 100 * (counts["observa"] + counts["ejecuta"]) / len(rules) if rules else 0.0
    ok = sum(1 for s in scenarios if s.conforms)
    gaps = [s for s in scenarios if not s.conforms]
    bad = sum(SEVERITY_WEIGHT[s.severity] for s in gaps)
    index = 100 * ok / (ok + bad) if ok + bad else 100.0
    sev = {k: sum(1 for s in gaps if s.severity == k) for k in SEVERITIES}
    false_pass = sum(1 for s in gaps if s.expect_result == "pass")
    return {"e_pct": e_pct, "r_pct": r_pct, "index": index, "classes": classes, "counts": counts,
            "sev": sev, "n": len(scenarios), "conformes": ok, "unreliable_pass": sev["crítica"] > 0, "false_pass": false_pass}


def req_status(reqs_scenarios: list[Scenario]) -> str:
    ok = [s.conforms for s in reqs_scenarios]
    if all(ok):
        return "cubierta en lo examinado"
    if any(ok):
        return "parcial"
    return "no cubierta"


def dumps(o: Any) -> str:
    return json.dumps(o, ensure_ascii=False, indent=2)
