import asyncio
import json
import shutil
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters
from helpers import make_target, write
from verificador_mcp.checks.base import SKIP_DIRS
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import run_check
from verificador_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[2]
RULE = "M04.FAST_HASH"


def prepare(tmp_path):
    p, q = make_target(tmp_path, app={"marker.txt": "demo"})
    p.remediation_enabled = True
    digest = tree_digest(p.repository_root, SKIP_DIRS)["sha256"]
    write(p.reference_root, "ref1.json", {"artifact_revision": "r1", "artifact_digest": digest})
    data = {"scope_id":"scope1","artifact_revision":"r1",
            "items":[{"user":"demo", "stored":"a"*32},{"user":"demo2","stored":"b"*32}]}
    write(p.evidence_input_root/"ev1", "credentials.json", data)
    return p, q


def test_lookup_real_client(tmp_path):
    p, q = prepare(tmp_path)
    result, _, _ = run_check(p, q, "M04")
    root = p.reports_root / result.report_id
    before = tree_digest(root, [])
    args = dict(target_id="app", scope_id="scope1", report_id=result.report_id, rule_id=RULE)

    async def run():
        async with Client(create_server(p)) as client:
            tools = (await client.list_tools()).tools
            assert len(tools) == 27
            schema = next(t.output_schema for t in tools if t.name == "get_remediation")
            assert "items" in schema["properties"]
            async def call(fields):
                return await client.call_tool("get_remediation", fields)
            a = await call(args)
            assert not a.is_error, a.content
            items = a.structured_content["items"]
            assert len(items) == 2 and items[0]["item_id"] != items[1]["item_id"]
            assert all(x["guide"]["steps"] and x["action"] == "fix_control" for x in items)
            assert "demo2" not in str(a.structured_content)
            one = await call(dict(args, rule_id=None, item_id=items[0]["item_id"]))
            assert one.structured_content["items"] == [items[0]]
            for change in ({"scope_id":"other"}, {"target_id":"other"}, {"report_id":"invalid"},
                           {"item_id":items[0]["item_id"]}, {"extra":True}):
                assert (await call(dict(args, **change))).is_error
            assert tree_digest(root, []) == before
            (root/"cases.json").write_text("[]")
            assert (await call(args)).is_error
    asyncio.run(run())


@pytest.mark.parametrize("data", [[], {"artifact_revision":"r1", "items":[]}])
def test_rem_requires_bound_evidence(tmp_path, data):
    p, q = prepare(tmp_path)
    write(p.evidence_input_root/"ev1", "credentials.json", data)
    result, cases, _ = run_check(p, q, "M04")
    assert result.technical_result.value != "pass"
    assert any(c.status.value == "inconclusive" for c in cases)


def test_unpinned_report_never_suggests_a_fix(tmp_path):
    p, q = prepare(tmp_path)
    write(p.reference_root,"ref1.json",{"artifact_revision":"r1"})
    r, _, _ = run_check(p,q,"M04")
    async def run():
        async with Client(create_server(p)) as client:
            resp = await client.call_tool("get_remediation", dict(target_id="app", scope_id="scope1",
                                          report_id=r.report_id,rule_id=RULE))
            assert resp.structured_content["status"] == "blocked"
            assert all(i["action"] == "restore_context" for i in resp.structured_content["items"])
    asyncio.run(run())


def test_demo_over_stdio(tmp_path):
    d = tmp_path / "demo"
    shutil.copytree(ROOT / "examples/credenciales", d)
    params = StdioServerParameters(command="/usr/local/bin/verificador-mcp", env={"PYTHONPATH": str(Path(__file__).resolve().parents[2]/"src")}, args=["--profile",str(d/"target.toml")])
    async def run():
        async with Client(params) as client:
            base = dict(target_id="credenciales-demo", scope_id="demo")
            report = await client.call_tool("validate_password_storage",
                                            dict(base, reference_set_id="demo", evidence_set_id="demo"))
            assert report.structured_content["technical_result"] == "fail"
            advice = await client.call_tool("get_remediation",
                                            dict(base, report_id=report.structured_content["report_id"], rule_id=RULE))
            out = advice.structured_content
            assert out["status"] == "ok" and out["legal_conclusion"] == "not_determined"
            assert out["items"][0]["guide"]["rule_id"] == RULE
    asyncio.run(run())
