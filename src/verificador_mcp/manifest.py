"""Manifiesto de construcción (SPEC §38.2): estado real, no el 'especificado' del catálogo.

Se cuentan solo aserciones ejecutadas y vinculadas en JUnit. Una sonda cuenta
sólo si está en IMPLEMENTED_PROBES. No se marca nada como completo por existir un archivo.
"""
from __future__ import annotations

import inspect
import json
import re
import sys
from pathlib import Path
from typing import Optional

from .capabilities import STATIC_NATIVE
from .catalog import Catalog
from .point_eval import EVALUATORS
from .point_map import point_rules
from .probes import IMPLEMENTED_PROBES
from .registry import TOOL_BY_CHECK, implemented_checks
from .standards import check_surface_references, refs_for_rule

ROOT = Path(__file__).resolve().parents[2]
ACCEPTANCE = [f"T{i:02d}" for i in range(1, 21)] + [f"X{i:02d}" for i in range(1, 17)] + [f"Y{i:02d}" for i in range(1, 11)]

# Reglas de cobertura: por diseño solo emiten `passed` o `inconclusive`; su resultado adverso correcto según el SPEC es
# `inconclusive` (cobertura incompleta), nunca `failed`/`review_required`. Cuentan como probadas con `passed` + `inconclusive`
# y se listan en el manifiesto (`coverage_rules`) para que la excepción no quede oculta.
COVERAGE_RULES: dict[str, str] = {
    "M02.SINK_UNAVAILABLE": "SPEC §11 ¶3: «No respuesta de un sink: cobertura incompleta». La regla mide cobertura del sink; "
                            "su resultado adverso es `inconclusive`, no un fallo técnico.",
}
ADVERSE = ("failed", "review_required")

# Ejecutores reales de cada grupo del manifiesto (función que produce el resultado del grupo).
EXECUTORS = {"controls": "verificador_mcp.control.run_control", "points": "verificador_mcp.card.evaluate_points",
             "surfaces": "verificador_mcp.surface.run_surface_coverage"}
# Lecturas de `Ctx` que equivalen a un adaptador de entrada (checks/base.py).
CTX_ADAPTERS = {"ctx.code_model(": "readers.code", "ctx.pii_registry(": "readers.pii", "ctx.envelope(": "evidence-cases/1",
                "ctx.evidence_json(": "evidence.provided_file", "ctx.read_evidence(": "evidence.provided_file",
                "ctx.read_source(": "evidence.provided_file", "ctx.repo_files(": "repository.files"}


def is_tested(rid: str, outcomes) -> bool:
    """Par de aserciones ejecutadas: `passed` y un resultado adverso (para reglas de cobertura, `inconclusive`)."""
    adverse = ADVERSE + (("inconclusive",) if rid in COVERAGE_RULES else ())
    return "passed" in outcomes and any(k in outcomes for k in adverse)


def _module_source(check) -> str:
    try:
        return inspect.getsource(sys.modules[type(check).__module__])
    except (OSError, TypeError, KeyError):
        return ""


def adapter_ids(check) -> list[str]:
    """Adaptadores que usa realmente el módulo: imports de `readers`, lecturas de `Ctx` y sondas registradas de sus reglas."""
    src = _module_source(check)
    out = set()
    for sub, names in re.findall(r"from \.\.readers(\.[\w.]+)? import ([\w ,]+)", src):
        if sub:
            out.add("readers." + sub.strip(".").split(".")[0])
        else:
            out.update("readers." + n.strip().split(" ")[0] for n in names.split(",") if n.strip())
    out.update(a for call, a in CTX_ADAPTERS.items() if call in src)
    out.update(f"probe:{r.probe_id}" for r in check.rules if r.probe_id and r.probe_id in IMPLEMENTED_PROBES)
    return sorted(out)


def native_rules(impl: dict) -> set[str]:
    """Reglas que emiten casos con observación nativa (`ctx.case(..., native=...)`): las únicas atribuibles a MOB*/DSK* (Y04)."""
    out = set()
    for c in impl.values():
        src = _module_source(c)
        for m in re.finditer(r"ctx\.case\(", src):
            depth, i = 1, m.end()
            while depth and i < len(src):
                depth += {"(": 1, ")": -1}.get(src[i], 0)
                i += 1
            call = src[m.end():i]
            rid = re.match(r'\s*"(M\d\d\.[A-Z0-9_]+)"', call)
            if rid and re.search(r"\bnative=(?!None)", call):
                out.add(rid.group(1))
    return out


def _std_refs(rule_ids) -> list[str]:
    return sorted({ref for r in rule_ids for ref in refs_for_rule(r)})


NO_STD = ("ninguna regla del grupo tiene referencia oficial verificada en catalogs/standards/project_map.json "
          "(la correspondencia regla→requisito es propuesta y solo se publica si el identificador existe en el catálogo local)")


# Evaluadores propios por punto de ficha (SPEC §29, `point_eval.py`). Los demás puntos se evalúan solo con las reglas M
# mapeadas y su cobertura es parcial.
POINT_EVALUATORS: frozenset[str] = frozenset(EVALUATORS)  # puntos con evaluador propio (point_eval)


def rule_kind(rule) -> str:
    """'probe' si exige sonda, 'evidence' si depende de evidencia aportada, 'static' si lee código/config/esquemas.

    Clasificación por `inputs` de la regla (heurística declarada en el manifiesto)."""
    if rule.probe_id:
        return "probe"
    if any(("evidence" in str(i).lower()) or ("cases.json" in str(i)) or str(i).endswith(".json") and not str(i).startswith("reference") for i in rule.required_inputs):
        return "evidence"
    return "static"


def _tests_text(tests_dir: Path) -> tuple[str, list[str]]:
    txt = "".join(p.read_text(encoding="utf-8") for p in sorted(tests_dir.rglob("*.py")))
    return txt, re.findall(r"def (test_\w+)", txt)


def build_manifest(catalog: Catalog, tests_dir: Optional[Path] = None, results: Optional[dict] = None, assertions=None) -> dict:
    tests_dir = tests_dir or ROOT / "tests"
    txt, names = _tests_text(tests_dir)
    impl = implemented_checks()
    rules = {r.rule_id: (cid, r) for cid, c in impl.items() for r in c.rules}
    assertions = assertions or {}
    tested = {rid for rid in rules if is_tested(rid, assertions.get(rid, {}))}

    def rule_state(rid: str) -> dict:
        cid, r = rules[rid]
        return {"rule_id": rid, "implemented": True, "tested": rid in tested, "executed_assertions": assertions.get(rid, {}), "probe_id": r.probe_id,
                # Sin probe_id la regla no tiene sonda: `false`, nunca se presume disponible.
                "probe_available": bool(r.probe_id) and r.probe_id in IMPLEMENTED_PROBES,
                "coverage_rule": rid in COVERAGE_RULES}

    adapters = {cid: adapter_ids(c) for cid, c in impl.items()}
    checks = {}
    for cid in TOOL_BY_CHECK:
        c = impl.get(cid)
        rs = [rule_state(r.rule_id) for r in c.rules] if c else []
        checks[cid] = {
            "tool": TOOL_BY_CHECK[cid], "implementation_state": "implemented" if c else "not_implemented",
            "executor_id": f"{type(c).__module__}.{type(c).__name__}" if c else None,
            "adapter_ids": adapters.get(cid, []),
            "standard_refs": _std_refs(x["rule_id"] for x in rs),
            "rules_total": len(rs), "rules_tested": sum(x["tested"] for x in rs),
            "rules_without_probe": sorted(x["rule_id"] for x in rs if x["probe_id"] and not x["probe_available"]),
            "rules": rs, "limitations": ["isolated_test sólo con sonda registrada; el resto se evalúa sobre evidencia aportada."],
        }
    from .control_map import control_rules
    controls = {}
    for cid, c in catalog.controls.items():
        ck = {k: f"{checks[k]['rules_tested']}/{checks[k]['rules_total']}" for k in c["check_ids"]}
        state = "implemented_tested" if all(checks[k]["rules_total"] and checks[k]["rules_tested"] == checks[k]["rules_total"] for k in c["check_ids"]) else "implemented_partially_tested"
        controls[cid] = {"implementation_state": state, "check_ids": c["check_ids"], "rules_tested_by_check": ck,
                         "executor_id": EXECUTORS["controls"],
                         "adapter_ids": sorted({a for k in c["check_ids"] for a in adapters.get(k, [])}),
                         "standard_refs": _std_refs(control_rules(cid)), "source_locator": c.get("source_locator"),
                         "human_residual": c["human_residual"], "limitations": ["la parte humana no se automatiza"]}
    points = {}
    for pid, p in catalog.points.items():
        fam, rs = point_rules(pid)
        ok = all(r in rules for r in rs)
        all_t = ok and all(r in tested for r in rs)
        dyn = sorted({rules[r][1].probe_id for r in rs if r in rules and rules[r][1].probe_id and rules[r][1].probe_id not in IMPLEMENTED_PROBES})
        kinds = {r: rule_kind(rules[r][1]) for r in rs if r in rules}
        gaps = []
        if pid not in POINT_EVALUATORS:
            gaps.append("no_point_evaluator")
        if dyn:
            gaps.append("probe_missing")
        if not any(k == "static" for k in kinds.values()):
            gaps.append("no_static_inspection")
        points[pid] = {"implementation_state": ("rules_implemented_tested" if all_t else "rules_implemented_partially_tested") if ok else "not_implemented",
                       "point_predicate_evaluated": pid in POINT_EVALUATORS, "implementation_gap": gaps,
                       "executor_id": f"verificador_mcp.point_eval.EVALUATORS[{pid}]" if pid in POINT_EVALUATORS else EXECUTORS["points"],
                       "traceability_family": fam,
                       "adapter_ids": sorted({a for r in rs for a in adapters.get(r.split(".")[0], [])}),
                       "standard_refs": _std_refs(rs), "rule_ids": rs, "rule_kinds": kinds, "automation": p["automation"], "mapping_state": "agent_proposed",
                       "requirement_coverage": "partial", "missing_probes": dyn, "human_residual": p["human_residual"],
                       "limitations": ["la parte humana no se automatiza", "mapeo punto→regla propuesto (agent_proposed)"]
                                      + [f"implementation_gap: {g}" for g in gaps]}
    surfaces = {}
    nat_rules = native_rules(impl)
    unresolved = {}
    for u in check_surface_references(catalog.raw["platform_profiles"])["unresolved"]:
        unresolved.setdefault(u["surface_id"], []).append(u["token"])
    for plat in catalog.raw["platform_profiles"]:
        for s in plat["surfaces"]:
            native = plat["platform_id"] in ("mobile", "desktop")
            lvl = "static_manifest_inspection_only" if s["surface_id"] in STATIC_NATIVE else ("provided_evidence_only_no_device_connector" if native else "static_and_provided_evidence")
            # Aserciones enlazables: reglas de los checks de la superficie (surface.py solo admite reglas de esos checks).
            bindable = [r.rule_id for k in s["check_ids"] if k in impl for r in impl[k].rules]
            # Reglas cuyos escenarios pueden atribuirse a la superficie sin violar Y04: en web/api las no nativas; en MOB*/DSK*
            # solo las de observación nativa y solo si la superficie tiene lector estático nativo (STATIC_NATIVE).
            if not native:
                fixture_rules, basis = [r for r in bindable if r not in nat_rules], "rules_of_check_ids_non_native"
            elif s["surface_id"] in STATIC_NATIVE:
                fixture_rules, basis = [r for r in bindable if r in nat_rules], "native_observation_rules_of_check_ids"
            else:
                fixture_rules, basis = [], "none_no_device_connector"
            surfaces[s["surface_id"]] = {"platform": plat["platform_id"], "check_ids": s["check_ids"], "support": lvl,
                                         "implementation_state": "implemented" if all(k in impl for k in s["check_ids"]) else "not_implemented",
                                         "executor_id": EXECUTORS["surfaces"],
                                         "adapter_ids": sorted({a for k in s["check_ids"] for a in adapters.get(k, [])
                                                                if (not native and a != "readers.native") or a in ("evidence-cases/1", "evidence.provided_file")
                                                                or (a == "readers.native" and s["surface_id"] in STATIC_NATIVE)}),
                                         "standard_refs": [s["project_standard_reference"]], "standard_refs_unresolved": unresolved.get(s["surface_id"], []),
                                         "source_locator": s["source_locator"],
                                         "_bindable": bindable, "_fixture_rules": fixture_rules, "fixture_attribution": basis,
                                         "limitations": ["sin conector de dispositivo/OS"] if native else []}
    acc = {}
    for i in ACCEPTANCE:
        hit = [n for n in names if re.search(rf"(?<![A-Za-z0-9]){i}(?![0-9])", n)]
        acc[i] = {"tests": hit, "result": (results or {}).get(i, "not_run_by_manifest") if hit else "no_tagged_test"}
    missing_probes = sorted({p for c in checks.values() for p in (rules[x][1].probe_id for x in [r["rule_id"] for r in c["rules"]]) if p and p not in IMPLEMENTED_PROBES})
    native_no_connector = sorted(k for k, v in surfaces.items() if v["support"] in ("static_manifest_inspection_only", "provided_evidence_only_no_device_connector"))
    limits = []
    if missing_probes:
        limits.append(f"faltan sondas activas {missing_probes}")
    if native_no_connector:
        limits.append("mobile/desktop sin conector de dispositivo (solo manifiestos y evidencia aportada)")
    if not all(v["tests"] for v in acc.values()):
        limits.append("hay pruebas de aceptación sin test etiquetado")
    limits.append("mapeo punto→regla y control→regla propuesto (agent_proposed, Y05); las sondas HTTP requieren un objetivo de ensayo y casos que declare el operador")
    for group, schema in ((checks, "CheckRequest"), (controls, "ControlRequest"),
                          (points, "CardRequest"), (surfaces, "SurfaceRequest")):
        for key, item in group.items():
            ids = [x["rule_id"] for x in item["rules"]] if group is checks else item.get("rule_ids", [])
            fix_ids = ids
            if group is controls:
                ids = fix_ids = control_rules(key)
            if group is surfaces:
                ids, fix_ids = item.pop("_bindable"), item.pop("_fixture_rules")
            item["input_schema_id"] = schema
            item["assertion_ids"] = sorted(set(ids))
            item["fixture_case_ids"] = sorted({sid for r in fix_ids for rows in assertions.get(r, {}).values() for sid in rows})
            # Campo del §38.2 vacío: se declara con su motivo, nunca se omite en silencio.
            reasons = {}
            if not item["standard_refs"]:
                reasons["standard_refs"] = NO_STD
            if not item["adapter_ids"]:
                reasons["adapter_ids"] = "sin adaptador de entrada identificable para este grupo"
            if not item["assertion_ids"]:
                reasons["assertion_ids"] = "sin reglas asociadas"
            if not item["fixture_case_ids"]:
                reasons["fixture_case_ids"] = ("superficie nativa sin conector de dispositivo/OS: ningún escenario se atribuye a la plataforma (Y04)"
                                               if group is surfaces and item["fixture_attribution"] == "none_no_device_connector"
                                               else "sin aserciones ejecutadas en JUnit para estas reglas (o manifiesto generado sin --junit)")
            item["empty_field_reasons"] = reasons
            if group is surfaces:
                item["limitations"].append("La atribución requiere surface_assertions en el perfil de cada proyecto")
                item["limitations"].append("fixture_case_ids: escenarios de validación de las reglas de sus checks; no acreditan por sí solos la superficie ni la plataforma")
    if len(tested) != len(rules):
        limits.append("faltan pares de aserciones favorables y adversas por regla")
    if any(v["result"] != "pass" for v in acc.values()):
        limits.append("aceptación incompleta")
    complete = not limits
    return {
        "manifest_version": "1", "spec": "2.2",
        "complete_delivery": complete,
        "complete_delivery_reason": "; ".join(limits),
        "implemented_probes": sorted(IMPLEMENTED_PROBES),
        "coverage_rules": [{"rule_id": rid, "reason": why, "adverse_outcome_accepted": "inconclusive", "tested": rid in tested}
                           for rid, why in sorted(COVERAGE_RULES.items()) if rid in rules],
        "checks": checks, "controls": controls, "points": points,
        "surfaces": surfaces, "acceptance": acc,
        "summary": {
            "checks_implemented": sum(v["implementation_state"] == "implemented" for v in checks.values()),
            "rules_total": len(rules), "rules_tested": len(tested), "points_total": len(points),
            "points_rules_tested": sum(v["implementation_state"] == "rules_implemented_tested" for v in points.values()),
            "points_with_point_evaluator": sum(v["point_predicate_evaluated"] for v in points.values()),
            "points_with_static_inspection": sum("no_static_inspection" not in v["implementation_gap"] for v in points.values()),
            "points_without_dedicated_evaluator": sum("no_point_evaluator" in v["implementation_gap"] for v in points.values()),
            "controls_total": len(controls), "surfaces_total": len(surfaces),
        },
    }


def run_acceptance(tests_dir: Optional[Path] = None) -> dict:
    """Ejecuta la suite con pytest y devuelve {ID T/X/Y: 'pass'|'fail'} según los tests etiquetados con ese ID."""
    import subprocess
    import sys
    import tempfile
    import xml.etree.ElementTree as ET

    tests_dir = tests_dir or ROOT / "tests"
    with tempfile.TemporaryDirectory() as tmp:
        xml = Path(tmp) / "junit.xml"
        proc = subprocess.run([sys.executable, "-m", "pytest", str(tests_dir), "-q", f"--junitxml={xml}"], cwd=ROOT, capture_output=True, text=True)
        if not xml.is_file():
            return {i: "incomplete" for i in ACCEPTANCE}
        suite = ET.parse(xml).getroot()
        incomplete = getattr(proc, "returncode", 0) not in (0, 1) or any(
            c.find("error") is not None for c in suite.iter("testcase"))
    out: dict[str, str] = {}
    for case in suite.iter("testcase"):
        failed = case.find("failure") is not None or case.find("error") is not None
        for i in ACCEPTANCE:
            if re.search(rf"(?<![A-Za-z0-9]){i}(?![0-9])", case.get("name", "")):
                if failed or out.get(i) == "fail":
                    out[i] = "fail"
                elif incomplete or case.find("skipped") is not None or out.get(i) == "incomplete":
                    out[i] = "incomplete"
                else:
                    out[i] = "pass"
    return out


def junit_evidence(paths):
    import xml.etree.ElementTree as ET
    assertions, results = {}, {}
    for path in paths:
        for case in ET.parse(path).iter("testcase"):
            status = ("fail" if case.find("failure") is not None or case.find("error") is not None
                      else "incomplete" if case.find("skipped") is not None else "pass")
            for code in ACCEPTANCE:
                if re.search(rf"(?<![A-Za-z0-9]){code}(?![0-9])", case.get("name", "")):
                    rank = {"pass": 0, "incomplete": 1, "fail": 2}
                    if rank[status] >= rank[results.get(code,"pass")]:
                        results[code] = status
            if status == "pass":
                for prop in case.findall("properties/property"):
                    if prop.get("name") == "rule_assertion":
                        sid, rule, outcome = prop.get("value").split("|")
                        ids = assertions.setdefault(rule, {}).setdefault(outcome, [])
                        if sid not in ids:
                            ids.append(sid)
    return results, assertions


def main() -> None:
    import argparse

    ap = argparse.ArgumentParser(prog="verificador-manifest")
    ap.add_argument("--out", default=str(ROOT / "build-manifest.json"))
    ap.add_argument("--run-acceptance", action="store_true", help="ejecuta pytest y registra el resultado real de T/X/Y")
    ap.add_argument("--junit", nargs="+", type=Path)
    args = ap.parse_args()
    from .server import DEFAULT_CATALOG
    cat = Catalog(DEFAULT_CATALOG)
    results, assertions = junit_evidence(args.junit) if args.junit else (None, None)
    m = build_manifest(cat, results=run_acceptance() if args.run_acceptance else results, assertions=assertions)
    Path(args.out).write_text(json.dumps(m, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(m["summary"], indent=2), "\ncomplete_delivery:", m["complete_delivery"], "-", m["complete_delivery_reason"])


if __name__ == "__main__":
    main()
