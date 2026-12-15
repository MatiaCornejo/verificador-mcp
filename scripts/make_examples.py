"""Genera examples/good y examples/bad (fixtures) y ejecuta los 12 checks, la ficha F02 y la trazabilidad.

Los reportes quedan en examples/<bundle>/verification-results/. Nada aquí es una aplicación real:
son entradas sintéticas para demostrar el detector (SPEC §4).
"""
from __future__ import annotations

import copy
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "tests" / "unit")]

import test_m01_m03_m04 as A  # noqa: E402
import test_m02_to_m12 as B  # noqa: E402
from helpers import envelope, write  # noqa: E402
from verificador_mcp.card import run_card  # noqa: E402
from verificador_mcp.catalog import Catalog  # noqa: E402
from verificador_mcp.control import run_control  # noqa: E402
from verificador_mcp.surface import run_surface_coverage  # noqa: E402
from verificador_mcp.config import load_profile  # noqa: E402
from verificador_mcp.contracts import CardRequest, CheckRequest, ControlRequest, SurfaceRequest, TraceabilityRequest  # noqa: E402
from verificador_mcp.registry import TOOL_BY_CHECK  # noqa: E402
from verificador_mcp.runner import run_check  # noqa: E402
from verificador_mcp.traceability import run_traceability  # noqa: E402

CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
REV = "release-12"
SHA = A.sha


def good_parts() -> tuple[dict, dict, dict]:
    app = {"openapi.json": {**A.OPENAPI, "security": [{"bearer": []}]}, "src/pay.py": "if False:\n    import requests\n    requests.post('https://api.stripe.com/v1/charges')\n"}
    ref = {"artifact_revision": REV}
    ev: dict = {}
    ref["M01"] = {"inventory": A.FULL_INV, "destinations": A.DEST}
    ref["M02"] = B.M02_REF["M02"]
    ev.update({"logs/app.log": "INFO ok\n", "logs/audit.log": f"{B.CAN}\n"})
    t = "id,email\n1,a@example.com\n"
    ref["M03"] = {"datasets": [{"dataset_id": "syn", "path": "syn.csv"}], "required_safeguards": ["encrypted"]}
    ev.update({"syn.csv": t, "provenance.json": [{"dataset_id": "syn", "sha256": SHA(t), "provenance": "synthetic"}]})
    ref["M04"] = {"baseline": A.BASE, "synthetic_passwords": {}}
    ev["credentials.json"] = [{"user": "alice", "stored": A.ARGON_OK}, {"user": "bob", "stored": A.ARGON_OK.replace("c29tZXNhbHQ", "b3RoZXJzYWx0")}]
    ref["M05"] = {"field_allowlist": {"user": ["id", "name"]}, "special_profiles": ["minor"]}
    ref["M05"]["deny_codes"] = B.DENY_CODES
    api = [dict(c, surface="api") for c in B.ALL_KINDS]
    web = [dict(c, case_id=c["case_id"] + "-web", surface="web") for c in B.ALL_KINDS if c["kind"] in ("cross_subject", "positive_control")]
    web[0]["positive_id"] = "g-web"
    extra = [{"case_id": "bio", "kind": "biometric", "surface": "api", "observations": {"alternative_path_works": True, "template_in_response": False, "template_in_logs": False}},
             {"case_id": "sp", "kind": "special_profile", "surface": "api", "observations": {"profile": "minor", "profile_missing": True, "effective_profile": "restricted"}}]
    ev["authz-cases.json"] = envelope("M05", api + web + extra)
    ref["M06"] = B.M06_REF["M06"]
    ev["backup-cases.json"] = envelope("M06", B.M06_OK)
    ref["M07"] = dict(B.M07_REF["M07"], export_fields=["name", "email"])
    ev["rights-cases.json"] = envelope("M07", B.M07_OK + [
        {"case_id": "rect", "kind": "rectification", "observations": {"corrected_value": "B", "final_value": "B", "destination_down": True, "destination_state": "pending", "destinations": {"search": "applied"}}},
        {"case_id": "port", "kind": "portability", "observations": {"exported_fields": ["name", "email"], "parseable": True, "authorized": True}},
        {"case_id": "idem", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 1}}])
    ref["M08"] = {"treatments": [B.TREAT], "geolocation": {"max_precision_m": 100, "min_interval_s": 60}}
    ev.update({"decisions.json": [B.DEC], "precondition-cases.json": B.PRE})
    ev["consent-cases.json"] = envelope("M08", [{"case_id": "c1", "kind": "consent_sequence", "observations": {
        "events": [{"version": 1, "type": "grant"}, {"version": 2, "type": "withdraw"}], "final_state": "withdrawn", "optional_use_allowed": False, "duplicate_effects": 0}},
        {"case_id": "geo", "kind": "geolocation", "observations": {"precision_m": 500, "interval_s": 600, "background_collection": False, "alternative_path_after_refusal": True}}])
    ref["M09"] = B.M09_REF["M09"]
    ev["erasure-cases.json"] = envelope("M09", B.M09_OK + [{"case_id": "idem", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 1}}])
    ref["M10"] = {"approved": B.APPROVED}
    ev["traffic-cases.json"] = envelope("M10", B.M10_ENV["cases"] + [{"case_id": "redir", "kind": "redirect", "observations": {"final_destination": "api.stripe.com"}}])
    ref["M11"] = B.M11_REF["M11"]
    ev["crypto-cases.json"] = B.M11_ENV_OK
    ref["M12"] = {"assumptions": B.ASSUME}
    ev["m12-cases.json"] = envelope("M12", [
        {"case_id": "rev", "kind": "change_review", "observations": {"critical": True, "review_ref": "PR-41", "branch_protection_ref": "cfg-3", "author": "ana", "reviewer": "luis"}},
        {"case_id": "ret", "kind": "finding_retest", "observations": {"findings": [{"id": "F1", "status": "fixed", "fix_ref": "c1", "retest_ref": "t1", "retest_result": "pass"}]}},
        {"case_id": "rb", "kind": "rollback_rehearsal", "observations": {"controls": ["db"], "version": "12", "irreversible_changes": [{"explanation": "columna eliminada, respaldo previo"}]}},
        {"case_id": "rep", "kind": "repeat_runs", "observations": {"runs": [
            {"run_id": "1", "inputs_digest": "d1", "environment": "ci", "tool_version": "1.0", "result": "pass"},
            {"run_id": "2", "inputs_digest": "d1", "environment": "ci", "tool_version": "1.0", "result": "pass"}]}}])
    ev["assessments.json"] = B.ASSESS
    return app, ref, ev


def bad_parts() -> tuple[dict, dict, dict]:
    app, ref, ev = copy.deepcopy(good_parts())
    ap = copy.deepcopy(app["openapi.json"])
    ap["components"]["schemas"]["User"]["properties"]["birthdate"] = {"type": "string"}      # M01: campo nuevo
    app["openapi.json"] = ap
    app["src/leak.py"] = "AWS_KEY = 'AKIAABCDEFGHIJKLMNOP'\nTRACKER = 'https://ads.tracker.io/c'\n"  # M11 secreto, M10/M01 destino nuevo
    t = "id,email\n1,synthetic@example.test\n"
    ev["syn.csv"] = t                                                                           # M03: copia productiva sin autorización
    ev["provenance.json"] = [{"dataset_id": "syn", "sha256": SHA(t), "provenance": "production_copy"}]
    ev["consent-cases.json"]["cases"][0]["observations"].update(final_state="granted", optional_use_allowed=True)  # F02.P02: evento antiguo reactiva
    ev["logs/app.log"] = f"INFO user {B.CAN} created\n"                                         # M02: canario
    ev["credentials.json"] = [{"user": "alice", "stored": "5f4dcc3b5aa765d61d8327deb882cf99"}]  # M04: hash rápido
    cases = copy.deepcopy(ev["authz-cases.json"]["cases"])
    next(c for c in cases if c["case_id"] == "b").update(status_code=200, foreign_data_returned=True)  # M05: tenant ajeno
    ev["authz-cases.json"] = envelope("M05", cases)
    bad7 = copy.deepcopy(ev["rights-cases.json"])
    bad7["cases"][-2]["observations"]["exported_fields"] = ["name"]                              # M07: portabilidad incompleta
    ev["rights-cases.json"] = bad7
    bad10 = copy.deepcopy(ev["traffic-cases.json"])
    bad10["cases"][-1]["observations"]["final_destination"] = "evil.example"                    # M10: redirect ajeno
    ev["traffic-cases.json"] = bad10
    bad12 = copy.deepcopy(ev["m12-cases.json"])
    bad12["cases"][1]["observations"]["findings"][0].pop("retest_ref")                          # M12: corregido sin retest
    ev["m12-cases.json"] = bad12
    bad9 = copy.deepcopy(B.M09_OK)
    bad9[0]["observations"]["residual_accessible"] = True                                       # M09: residuo
    ev["erasure-cases.json"] = envelope("M09", bad9)
    return app, ref, ev


def build(bundle: str, parts, root: Path = ROOT / "examples") -> Path:
    base = root / bundle
    if base.exists():
        shutil.rmtree(base)
    app, ref, ev = parts
    for rel, c in app.items():
        write(base / "application", rel, c)
    write(base / "references", "controles-v1.json", ref)
    for rel, c in ev.items():
        if rel in ("credentials.json", "decisions.json", "provenance.json") and isinstance(c, list):
            c = {"scope_id": "scope1", "artifact_revision": REV, "items": c}
        write(base / "test-evidence" / "ens-release-12", rel, c)
    (base / "target.toml").write_text(
        'target_id = "aplicacion-ejemplo"\nrepository_root = "./application"\nreference_root = "./references"\n'
        'evidence_input_root = "./test-evidence"\nreports_root = "./verification-results"\nenvironment = "isolated_test"\n'
        'platforms = ["web", "api"]\nactive_tests_enabled = false\ntest_profile_ids = []\n'
        '[surface_assertions.API02.isolation]\n"M05.CROSS_SUBJECT_ACCESS" = ["a"]\n'
        '[surface_assertions.WEB02.isolation]\n"M05.CROSS_SUBJECT_ACCESS" = ["a-web"]\n', encoding="utf-8")
    return base / "target.toml"


def run_all(toml: Path) -> dict:
    profile = load_profile(toml)
    req = CheckRequest(target_id="aplicacion-ejemplo", scope_id="scope1", reference_set_id="controles-v1", evidence_set_id="ens-release-12")
    out = {}
    for cid in TOOL_BY_CHECK:
        res, _, _ = run_check(profile, req, cid, CAT)
        out[cid] = (res.technical_result.value, res.coverage.passed, res.coverage.failed, res.coverage.review_required, res.coverage.not_executed, res.report_id)
    card, _ = run_card(profile, CardRequest(**{**req.model_dump(), "card_id": "F02", "point_ids": ["F02.P02"]}), CAT)
    out["F02.P02"] = (card.technical_result.value, 0, 0, 0, 0, card.report_id)
    for ctl in ("C05", "C10", "C19"):
        cres, _ = run_control(profile, ControlRequest(**{**req.model_dump(), "control_id": ctl}), CAT)
        out[ctl] = (cres.technical_result.value, cres.coverage["passed"], cres.coverage["failed"], cres.coverage["review_required"], cres.coverage["rules_not_executed"], cres.report_id)
    sres = run_surface_coverage(profile, SurfaceRequest(**req.model_dump()), CAT)
    out["SURFACES"] = (sres["technical_result"], sum(1 for x in sres["surfaces"] if x["technical_result"] == "pass"), sum(1 for x in sres["surfaces"] if x["technical_result"] == "fail"), 0,
                       sum(1 for x in sres["surfaces"] if not x["cases_executed"]), sres["report_id"])
    tr = run_traceability(profile, TraceabilityRequest(**{**req.model_dump(), "mapping_ids": ["TR05"]}), CAT)
    out["TR05"] = (tr["technical_result"], 0, 0, 0, 0, tr["report_id"])
    return out


if __name__ == "__main__":
    for name, parts in (("good", good_parts()), ("bad", bad_parts())):
        toml = build(name, parts)
        res = run_all(toml)
        print(f"\n== {name} ==")
        for k, (r, p, f, rv, ne, rid) in res.items():
            print(f"{k:8} {r:16} ok={p:<3} fail={f:<2} review={rv:<2} no_exec={ne:<2} {rid}")
