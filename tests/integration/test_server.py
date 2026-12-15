"""T01/T02/T20: servidor MCP real con cliente MCP real."""
from verificador_mcp.probes import IMPLEMENTED_PROBES
import asyncio
import json
from pathlib import Path

import pytest
from mcp import Client

from helpers import envelope, make_target
from verificador_mcp.server import create_server

CAT = Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json"
CHECK_TOOLS = {
    "validate_data_inventory", "validate_observability_exposure", "validate_test_data", "validate_password_storage",
    "validate_authorization", "validate_backups_restore", "validate_data_subject_rights", "validate_purpose_prerequisites",
    "validate_erasure_restriction", "validate_processing_destinations", "validate_crypto_secrets", "validate_required_assessments",
}
BASE = {"target_id": "app", "scope_id": "scope1", "reference_set_id": "ref1"}


def call(srv, name, args):
    async def go():
        async with Client(srv) as c:
            return await c.call_tool(name, args)
    return asyncio.run(go())


def tools(srv):
    async def go():
        async with Client(srv) as c:
            return (await c.list_tools()).tools
    return asyncio.run(go())


@pytest.fixture
def srv(tmp_path):
    profile, _ = make_target(tmp_path, app={"a.py": "x=1\n"}, reference={"M01": {}})
    return create_server(profile, CAT), profile


def test_T01_tools_listed_with_schemas(srv):
    s, _ = srv
    names = {t.name for t in tools(s)}
    assert CHECK_TOOLS <= names
    assert {"validate_priority_card", "validate_control", "validate_control_traceability", "list_validation_capabilities", "get_evidence_template"} <= names
    assert len(names) == 22
    forbidden = {"create_consent", "erase_subject", "approve_legal_basis", "authorize_release"}
    assert not forbidden & names
    for t in tools(s):
        assert t.input_schema["type"] == "object" and "target_id" in t.input_schema["properties"]


def test_T01_check_tool_returns_contract(srv):
    s, profile = srv
    r = call(s, "validate_data_inventory", dict(BASE, evidence_set_id="ev1"))
    assert not r.is_error
    d = r.structured_content
    assert d["check_id"] == "M01" and d["legal_conclusion"] == "not_determined" and d["schema_version"] == "2.2"
    assert d["technical_result"] != "pass"  # sin entradas nunca aprueba
    assert (profile.reports_root / d["report_id"] / "result.json").is_file()


def test_T02_extra_args_rejected(srv):
    s, _ = srv
    for extra in ("command", "approved_by", "sql", "check_id", "path"):
        r = call(s, "validate_data_inventory", dict(BASE, **{extra: "x"}))
        assert r.is_error, extra


def test_T02_path_and_unknown_target_rejected(srv):
    s, _ = srv
    assert call(s, "validate_data_inventory", dict(BASE, reference_set_id="../../etc/passwd")).is_error
    assert call(s, "validate_data_inventory", dict(BASE, target_id="otro")).is_error
    assert call(s, "validate_data_inventory", dict(BASE, evidence_set_id="/etc")).is_error


def test_isolated_test_blocked_without_profile(srv):
    s, _ = srv
    assert call(s, "validate_data_inventory", dict(BASE, mode="isolated_test", test_profile_id="tp1")).is_error


def test_capabilities_and_report_resource(srv):
    s, profile = srv
    r = call(s, "list_validation_capabilities", {"target_id": "app"})
    d = r.structured_content
    assert len(d["checks"]) == 12 and len(d["card_points"]) == 112 and d["implemented_probes"] == sorted(IMPLEMENTED_PROBES)
    assert any("provided_evidence_only_no_device_connector" == x["support"] for x in d["platform_surfaces"])
    res = call(s, "validate_data_inventory", dict(BASE, evidence_set_id="ev1")).structured_content

    async def read():
        async with Client(s) as c:
            return await c.read_resource(f"report://{res['report_id']}")
    out = asyncio.run(read())
    assert json.loads(out.contents[0].text)["report_id"] == res["report_id"]


def test_priority_card_and_traceability_tools(srv):
    s, _ = srv
    r = call(s, "validate_priority_card", dict(BASE, evidence_set_id="ev1", card_id="F03", point_ids=["F03.P02"]))
    assert not r.is_error and r.structured_content["subset"] is True
    r = call(s, "validate_priority_card", dict(BASE, card_id="F03", point_ids=["F01.I01"]))
    assert r.is_error  # punto de otra ficha
    r = call(s, "validate_control_traceability", dict(BASE, mapping_ids=["TR05"]))
    assert not r.is_error and r.structured_content["selection"]["mapping_ids"] == ["TR05"]


def test_control_and_surface_tools_over_real_client(srv):
    s, profile = srv
    r = call(s, "validate_control", dict(BASE, evidence_set_id="ev1", control_id="C10"))
    assert not r.is_error
    d = r.structured_content
    assert d["control_id"] == "C10" and d["technical_result"] != "pass" and d["legal_conclusion"] == "not_determined"
    assert d["manual_view"]["control"] == "C10"
    assert (profile.reports_root / d["report_id"] / "result.json").is_file()
    assert call(s, "validate_control", dict(BASE, control_id="C28")).is_error
    assert call(s, "validate_control", dict(BASE, control_id="C10", extra="x")).is_error

    r = call(s, "validate_surface_coverage", dict(BASE, evidence_set_id="ev1", platforms=["api"]))
    assert not r.is_error
    d = r.structured_content
    assert d["technical_result"] != "pass" and {x["platform"] for x in d["surfaces"]} == {"api"}
    assert all(x["cases_executed"] == 0 for x in d["surfaces"])
    assert call(s, "validate_surface_coverage", dict(BASE, platforms=["mobile"])).is_error  # fuera del perfil
    assert call(s, "validate_surface_coverage", dict(BASE, extra="x")).is_error


def test_get_evidence_template_tool_is_read_only_and_guarded(srv):
    s, profile = srv
    r = call(s, "get_evidence_template", {"target_id": "app", "check": "M12", "scope_id": "scope1", "reference_set_id": "ref1", "kinds": ["automated_decision"]})
    assert not r.is_error
    out = r.structured_content
    f = out["files"][0]
    assert f["file"] == "m12-cases.json" and f["envelope"]["artifact_revision"] == "release-12" and f["envelope"]["cases"][0]["template"] is True
    assert not list(profile.evidence_input_root.rglob("m12-cases.json"))  # no escribe archivos
    assert call(s, "get_evidence_template", {"target_id": "otro", "check": "M12", "scope_id": "scope1"}).is_error
    assert call(s, "get_evidence_template", {"target_id": "app", "check": "M01", "scope_id": "scope1"}).is_error
    assert call(s, "get_evidence_template", {"target_id": "app", "check": "M12", "scope_id": "../x"}).is_error
