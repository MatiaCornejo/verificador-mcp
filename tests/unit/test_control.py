import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from helpers import envelope, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import ControlRequest, TechnicalResult as R
from verificador_mcp.control import run_control
from verificador_mcp.control_map import CONTROL_RULES, control_rules
from verificador_mcp.registry import implemented_checks, load_all
from verificador_mcp.runner import PolicyError

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
EFF0 = {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}


def control(tmp, control_id, **kw):
    p, r = make_target(tmp, **kw)
    return run_control(p, ControlRequest(**{**r.model_dump(), "control_id": control_id}), CAT)[0]


def test_every_control_maps_only_implemented_rules_of_its_catalog_checks():
    load_all()
    impl = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    assert set(CONTROL_RULES) == set(CAT.controls)
    for cid, ctl in CAT.controls.items():
        for rule in control_rules(cid):
            assert rule in impl, (cid, rule)
            assert rule.split(".")[0] in ctl["check_ids"], (cid, rule)


def test_control_id_outside_range_is_rejected(tmp_path):
    _, r = make_target(tmp_path)
    with pytest.raises(ValidationError):
        ControlRequest(**{**r.model_dump(), "control_id": "C28"})


def test_C10_failing_portability_fails_control_and_names_the_rule(tmp_path):
    ev = {"rights-cases.json": envelope("M07", [{"case_id": "p", "kind": "portability", "observations": {"exported_fields": ["name"], "parseable": True, "authorized": True}}])}
    res = control(tmp_path, "C10", reference={"M07": {"export_fields": ["name", "email"]}, "M05": {}}, evidence=ev)
    assert res.technical_result is R.fail
    assert next(x for x in res.rule_results if x.rule_id == "M07.PORTABILITY_INCOMPLETE").technical_result is R.fail
    assert res.legal_conclusion == "not_determined" and res.requirement_coverage == "partial"


def test_control_without_evidence_never_passes(tmp_path):
    res = control(tmp_path, "C10", reference={"M07": {}, "M05": {}}, evidence={})
    assert res.technical_result is not R.pass_ and res.coverage["rules_executed"] == 0


def test_control_only_lists_its_own_rules_not_every_check_rule(tmp_path):
    res = control(tmp_path, "C10", reference={"M07": {}, "M05": {}}, evidence={})
    # las reglas condicionales sin material no cuentan en el resultado, pero se listan: ninguna se pierde en silencio
    assert {x.rule_id for x in res.rule_results} | set(res.optional_rules_without_material) == set(control_rules("C10"))
    assert {"M07.PORTABILITY_INCOMPLETE", "M07.RIGHT_CAPABILITY_NOT_FOUND"} <= set(res.optional_rules_without_material)
    assert "M07.DEADLINE_CRITERION_FAILED" not in {x.rule_id for x in res.rule_results}


def test_manual_view_has_manual_shape_and_never_claims_verifier_execution(tmp_path):
    ev = {"rights-cases.json": envelope("M07", [{"case_id": "p", "kind": "portability", "observations": {"exported_fields": ["name"], "parseable": True, "authorized": True}}])}
    res = control(tmp_path, "C10", reference={"M07": {"export_fields": ["name", "email"]}, "M05": {}}, evidence=ev)
    v = res.manual_view
    assert set(v) == {"control", "checks", "example_finding", "technical_result", "evidence_origin", "human_review", "legal_conclusion"}
    assert v["control"] == "C10" and v["example_finding"] == "PORTABILITY_INCOMPLETE" and v["technical_result"] == "fail"
    assert v["evidence_origin"] != "executed_by_verifier" and v["legal_conclusion"] == "not_determined"


def test_optional_rules_without_material_do_not_block_but_zero_evaluated_rules_never_pass(tmp_path, monkeypatch):
    import verificador_mcp.control as ctl

    # solo reglas condicionales sin material: no hay nada evaluado => nunca pass
    monkeypatch.setattr(ctl, "control_rules", lambda cid: ["M07.RIGHT_CAPABILITY_NOT_FOUND", "M07.PORTABILITY_INCOMPLETE"])
    res = control(tmp_path / "a", "C10", reference={"M07": {}}, evidence={})
    assert res.technical_result is R.inconclusive and res.rule_results == []
    assert set(res.optional_rules_without_material) == {"M07.RIGHT_CAPABILITY_NOT_FOUND", "M07.PORTABILITY_INCOMPLETE"}
    # una regla obligatoria sin evidencia sigue bloqueando el pass
    monkeypatch.setattr(ctl, "control_rules", lambda cid: ["M07.ORIGINAL_RECEIPT_CHANGED", "M07.RIGHT_CAPABILITY_NOT_FOUND"])
    res = control(tmp_path / "b", "C10", reference={"M07": {}}, evidence={})
    assert res.technical_result is R.inconclusive and [x.rule_id for x in res.rule_results] == ["M07.ORIGINAL_RECEIPT_CHANGED"]
    # una regla opcional que sí tiene material y falla se conserva
    app = {"api.py": 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/ping")\nasync def p(): pass\n'}
    ref = {"M07": {"right_routes": [{"right": "erasure", "method": "DELETE", "path_regex": "/me"}]}}
    monkeypatch.setattr(ctl, "control_rules", lambda cid: ["M07.RIGHT_CAPABILITY_NOT_FOUND"])
    res = control(tmp_path / "c", "C10", reference=ref, evidence={}, app=app)
    assert res.technical_result is R.review_required and not res.optional_rules_without_material
