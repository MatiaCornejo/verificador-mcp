"""Pruebas de interfaz, correlación, alcance y plantillas REM."""
import asyncio
import json
import shutil
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from helpers import write
from verificador_mcp.config import load_profile
from verificador_mcp.contracts import CheckRequest
from verificador_mcp.registry import implemented_checks
from verificador_mcp.remediation.catalog import load_catalog
from verificador_mcp.remediation.guidance import compose
from verificador_mcp.remediation.repository import read_source
from verificador_mcp.remediation.workflow import compare
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import run_check
from verificador_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[2]
ARGS = dict(target_id="credenciales-demo", scope_id="demo")
RULE = "M04.FAST_HASH"


@pytest.fixture
def demo(tmp_path):
    folder = tmp_path / "credenciales"
    shutil.copytree(ROOT / "examples/credenciales", folder)
    return load_profile(folder / "target.toml")


def report(profile, ev="demo"):
    req = CheckRequest(**ARGS, reference_set_id="demo", evidence_set_id=ev)
    result, _, _ = run_check(profile, req, "M04")
    return result.report_id


def source(p, rid):
    return read_source(p, ARGS["target_id"], ARGS["scope_id"], rid)


def test_stdio_flow(demo):
    params = StdioServerParameters(command="/usr/local/bin/verificador-mcp", env={"PYTHONPATH": str(Path(__file__).resolve().parents[2]/"src")}, args=[
        "--profile", str(demo.repository_root.parent / "target.toml")])

    async def go():
        async with Client(params) as c:
            tools = {t.name: t for t in (await c.list_tools()).tools}
            assert len(tools) == 27
            for name in ["generate_remediation_plan", "suggest_code_changes", "generate_remediation_tests",
                         "verify_remediation", "get_remediation"]:
                assert "properties" in tools[name].output_schema

            async def call(name, **opts):
                r = await c.call_tool(name, dict(ARGS, **opts))
                assert not r.is_error, r.content
                assert r.structured_content["legal_conclusion"] == "not_determined"
                return r.structured_content

            a, b = [(await call("validate_password_storage", reference_set_id="demo",
                                evidence_set_id=ev))["report_id"] for ev in ("demo", "after")]
            stamp = tree_digest(demo.reports_root, [])
            plan = await call("generate_remediation_plan", report_ids=[a])
            task = next(t for t in plan["tasks"] if t["rule_id"] == RULE)
            assert task["priority"] == "P1" and task["action"] == "fix_control"
            args = dict(report_id=a, item_id=task["item_id"])
            guide = await call("get_remediation", **args)
            assert guide["items"][0]["guide"]["rule_id"] == RULE
            change = await call("suggest_code_changes", **args, stack_id="python")
            assert change["level"] == "general" and change["stack_id"] is None
            design = await call("generate_remediation_tests", **args, format="pytest_outline")
            assert len(design["scenarios"]) == 3
            compile(design["pytest_outline"], "outline", "exec")
            ab = await call("verify_remediation", before_report_id=a, after_report_id=b,
                            item_ids=[task["item_id"]])
            assert ab["automatic_closure"] is False and ab["counts"]["improvement_observed"] == 1
            assert [r["state"] for r in ab["differences"] if r["selected"]] == ["improvement_observed"]
            assert tree_digest(demo.reports_root, []) == stamp
    asyncio.run(go())


def test_pagination_and_access(demo):
    a, b = report(demo), report(demo)
    async def go():
        async with Client(create_server(demo)) as client:
            async def plan(**kw):
                return await client.call_tool("generate_remediation_plan", {**ARGS, "report_ids":[a,b],
                                                                            "page_size":1, **kw})
            first = (await plan()).structured_content
            cursor = first["next_cursor"]
            assert cursor
            second = (await plan(cursor=cursor)).structured_content
            assert first["tasks"][0]["item_id"] != second["tasks"][0]["item_id"]
            for kw in [dict(report_ids=[a,a]), dict(scope_id="wrong"), dict(page_size=0),
                       dict(cursor=cursor, report_ids=[a]), dict(cursor=cursor, include_optional=True),
                       dict(report_ids=[]), dict(page_size=101)]:
                assert (await plan(**kw)).is_error
    asyncio.run(go())


@pytest.mark.parametrize("mutation,expected", [
    ("duplicate", "AMBIGUOUS_MATCH"), ("missing", "COVERAGE_LOSS"),
    ("policy", "CRITERIA_CHANGED"), ("unbound", "UNVERIFIED_REVISION")])
def test_comparison_guards(demo, mutation, expected):
    a = source(demo, report(demo))
    ev = demo.evidence_input_root / "after" / "credentials.json"
    ref = demo.reference_root / "demo.json"
    data = json.loads(ev.read_bytes())
    config = json.loads(ref.read_bytes())
    if mutation == "duplicate":
        data["items"] *= 2
    if mutation == "missing":
        data["items"] = []
    if mutation == "policy":
        config["M04"]["baseline"]["argon2"]["m_min"] = 1024
    if mutation == "unbound":
        config.pop("artifact_digest")
    write(ev.parent, ev.name, data)
    write(ref.parent, ref.name, config)
    rows, _ = compare(a, source(demo, report(demo,"after")), None)
    assert any(r.reason == expected for r in rows)
    assert all(r.state not in ("fixed", "improvement_observed") for r in rows)


def test_reordering_and_regression(demo):
    path = demo.evidence_input_root / "demo" / "credentials.json"
    dual = json.loads(path.read_bytes())
    other = json.loads((demo.evidence_input_root / "after" / "credentials.json").read_bytes())["items"][0]
    dual["items"].append(dict(other, scenario_id="second"))
    write(path.parent, path.name, dual)
    a = source(demo, report(demo))
    dual["items"].reverse()
    dual["items"][0]["stored"] = dual["items"][1]["stored"]
    write(path.parent, path.name, dual)
    rows, _ = compare(a, source(demo, report(demo)), None)
    assert sorted(r.state for r in rows if r.rule_id == RULE) == ["persists", "regression"]


@pytest.mark.parametrize("rule", [r for m in implemented_checks().values() for r in m.rules], ids=lambda r:r.rule_id)
def test_editorial_structure(rule):
    catalog,_ = load_catalog()
    guide = compose(rule, catalog)
    assert guide.rule_id == rule.rule_id and len(guide.steps) >= 3
    assert guide.required_evidence and guide.acceptance and guide.rollback
    assert set(guide.test_refs) == {rule.rule_id + "." + x for x in ("good", "bad", "missing")}



@pytest.mark.parametrize("filename,statement,language", [
    ("demo.py", "stored = hashlib.sha256(password.encode()).digest()", "python"),
    ("Demo.java", 'String password; MessageDigest.getInstance("MD5");', "java")
])
def test_confirmed_language(demo, filename, statement, language):
    from verificador_mcp.checks.base import SKIP_DIRS
    write(demo.repository_root, filename, statement)
    ref = demo.reference_root / "demo.json"
    data = json.loads(ref.read_bytes())
    data["artifact_digest"] = tree_digest(demo.repository_root, SKIP_DIRS)["sha256"]
    write(ref.parent, ref.name, data)
    rid = report(demo, "after")

    async def run():
        async with Client(create_server(demo)) as client:
            a = dict(ARGS, report_id=rid)
            response = await client.call_tool("get_remediation", dict(a, rule_id=RULE))
            item = next(i for i in response.structured_content["items"] if i["case_status"] == "failed")
            change = await client.call_tool("suggest_code_changes", dict(a, item_id=item["item_id"]))
            assert change.structured_content["level"] == "contextual"
            assert change.structured_content["stack_id"] == language
    asyncio.run(run())


def test_resolved_path_outside_scope(tmp_path, monkeypatch):
    """Complementa la prueba de enlaces real en equipos sin permiso de creación."""
    from verificador_mcp.config import ScopeError, resolve_in_scope
    root = tmp_path / "root"
    root.mkdir()
    original = Path.resolve
    def resolve(p, *args, **kwargs):
        if p == root / "link" / "file.txt":
            return tmp_path / "outside" / "file.txt"
        return original(p, *args, **kwargs)
    monkeypatch.setattr(Path, "resolve", resolve)
    with pytest.raises(ScopeError):
        resolve_in_scope(root, "link/file.txt")

