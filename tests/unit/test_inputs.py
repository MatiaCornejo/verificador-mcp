"""Plantillas, validación y plan de entradas por nivel (global/organización/proyecto)."""
from verificador_mcp.probes import IMPLEMENTED_PROBES
import asyncio
import json
from pathlib import Path

import pytest
from mcp import Client

from helpers import make_target, write
from verificador_mcp.inputs import (
    SPECS, build_global_policy, build_template, merge_organization, plan_verification, validate_input_doc,
)
from verificador_mcp.runner import PolicyError, load_reference
from verificador_mcp.server import create_server

CAT = Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json"


def test_templates_carry_no_thresholds():
    for level in ("organization", "project"):
        t = build_template(level)
        assert t["level"] == level and t["fields"]
        assert not _numbers(t["template"])  # sin umbrales inventados


def _numbers(node):
    if isinstance(node, dict):
        return [n for v in node.values() for n in _numbers(v)]
    if isinstance(node, list):
        return [n for v in node for n in _numbers(v)]
    return [node] if isinstance(node, (int, float)) and not isinstance(node, bool) else []


def test_every_spec_rule_exists_and_levels_partition():
    from verificador_mcp.registry import implemented_checks
    ids = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    for s in SPECS:
        assert set(s.rules) <= ids, s
    org = {(s.check, s.path) for s in SPECS if s.level == "organization"}
    proj = {(s.check, s.path) for s in SPECS if s.level == "project"}
    assert not org & proj
    assert ("M05", "age_rule") in org and ("M01", "inventory") in proj


def test_global_policy_declares_the_registered_probes_and_no_legal_conclusion():
    g = build_global_policy()
    assert g["implemented_probes"] == sorted(IMPLEMENTED_PROBES)
    assert any("nunca pass" in r for r in g["rules"])


def test_unfilled_template_is_pending_not_valid_data():
    t = build_template("organization")["template"]
    r = validate_input_doc("organization", t)
    assert r["valid"] and r["pending"]  # forma correcta, pero sin completar


def test_filled_org_file_has_no_pending_for_required():
    doc = {"M04": {"baseline": {"argon2": {"m_min": 19456, "t_min": 2, "p_min": 1}, "bcrypt": {"cost_min": 10}}},
           "M11": {"tls_baseline": {"min_version": "TLSv1.2"}},
           "M06": {"policy": {"encrypted_required": True, "retention_days_max": 30, "rto_s": 3600}},
           "M03": {"required_safeguards": ["encrypted"]}}
    r = validate_input_doc("organization", doc, ["M03", "M04", "M06", "M11"])
    assert r["valid"] and not r["pending"]


def test_wrong_level_unknown_key_and_type_are_errors():
    r = validate_input_doc("organization", {"M01": {"inventory": [{"x": 1}]}, "M99": {}, "M06": {"policy": {"rto_s": "x"}}}, ["M01", "M06"])
    paths = {p["path"] for p in r["problems"]}
    assert {"M01.inventory", "M99", "M06.policy.rto_s"} <= paths
    assert not r["valid"]


def test_project_pending_without_revision():
    r = validate_input_doc("project", {"M01": {"inventory": []}}, ["M01"])
    assert any(p["path"] == "artifact_revision" for p in r["pending"])


def test_merge_rejects_project_redefining_org_value():
    org = {"M09": {"retention": {"days": 30}}}
    assert merge_organization({"M09": {"retention": {"days": 30}}}, org)["M09"]["retention"]["days"] == 30
    with pytest.raises(ValueError, match="M09.retention.days"):
        merge_organization({"M09": {"retention": {"days": 999}}}, org)
    assert merge_organization({"M09": {"copy_map": []}}, org)["M09"]["retention"] == {"days": 30}


def test_runner_loads_extends_and_blocks_override(tmp_path):
    profile, _ = make_target(tmp_path, reference={"extends": "org1", "M07": {"sources": ["db"]}})
    write(tmp_path / "refs", "org1.json", {"M07": {"deadline_rule": {"days": 30}}})
    ref, raw = load_reference(profile, "ref1")
    assert ref["M07"]["deadline_rule"] == {"days": 30} and ref["M07"]["sources"] == ["db"]
    write(tmp_path / "refs", "ref1.json", {"artifact_revision": "release-12", "extends": "org1", "M07": {"deadline_rule": {"days": 1}}})
    with pytest.raises(PolicyError, match="redefine"):
        load_reference(profile, "ref1")


def test_plan_lists_missing_by_level_and_never_ready_without_evidence(tmp_path):
    profile, _ = make_target(tmp_path, reference={"extends": "org1", "M05": {"field_allowlist": {"user": ["id"]}}})
    write(tmp_path / "refs", "org1.json", {"M05": {"age_rule": {"min_age": 14}}})
    p = plan_verification(profile, "ref1", "ev1", ["M05", "M09"])
    m05 = next(c for c in p["checks"] if c["check_id"] == "M05")
    missing = {m["path"]: m["level"] for m in m05["missing_references"]}
    assert "M05.age_rule" not in missing and "M05.special_profiles" in missing
    assert missing["M05.matrix"] == "project"
    assert m05["status"] == "incomplete"  # falta authz-cases.json
    assert p["organization_set_id"] == "org1"
    m09 = next(c for c in p["checks"] if c["check_id"] == "M09")
    assert "M09.retention" in {m["path"] for m in m09["missing_references"]}


def test_plan_ready_when_everything_provided(tmp_path):
    profile, _ = make_target(
        tmp_path, reference={"M02": {"canaries": ["SYNTH_a_1"], "sinks": [{"sink_id": "a", "path": "l", "allowed": False}]}},
        evidence={"observability-cases.json": {}})
    p = plan_verification(profile, "ref1", "ev1", ["M02"])
    assert p["checks"][0]["status"] == "ready"


def test_plan_unknown_check_and_missing_reference(tmp_path):
    profile, _ = make_target(tmp_path)
    with pytest.raises(ValueError):
        plan_verification(profile, "ref1", None, ["M99"])
    with pytest.raises(ValueError):
        plan_verification(profile, "nope", None)


def _call(srv, name, args):
    async def go():
        async with Client(srv) as c:
            return await c.call_tool(name, args)
    return asyncio.run(go())


def test_tools_via_real_mcp_client(tmp_path):
    profile, _ = make_target(tmp_path, reference={"M01": {}})
    srv = create_server(profile, CAT)
    g = _call(srv, "get_global_policy", {"target_id": "app"})
    assert not g.is_error and g.structured_content["level"] == "global"
    t = _call(srv, "get_input_template", {"target_id": "app", "level": "project", "checks": ["M01"]})
    assert t.structured_content["template"]["M01"]["inventory"] == []
    v = _call(srv, "validate_input_file", {"target_id": "app", "level": "project", "reference_set_id": "ref1", "checks": ["M01"]})
    assert v.structured_content["pending"]
    p = _call(srv, "plan_verification", {"target_id": "app", "reference_set_id": "ref1", "checks": ["M01"]})
    assert p.structured_content["checks"][0]["status"] == "incomplete"
    bad = _call(srv, "plan_verification", {"target_id": "otro", "reference_set_id": "ref1"})
    assert bad.is_error
    extra = _call(srv, "get_input_template", {"target_id": "app", "level": "project", "write": True})
    assert extra.is_error
    path_escape = _call(srv, "validate_input_file", {"target_id": "app", "level": "project", "reference_set_id": "../x"})
    assert path_escape.is_error
