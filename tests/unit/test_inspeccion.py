"""Ensayos locales de análisis Inspección."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from mcp import Client
import pytest
from helpers import make_target, write
from verificador_mcp.catalog import Catalog
from verificador_mcp.config import load_profile
from verificador_mcp.contracts import CheckRequest
from verificador_mcp.manifest import junit_evidence, build_manifest
from verificador_mcp.reporting import publication, read_report, new_report_id
from verificador_mcp.runner import run_check
from verificador_mcp.runtime import bounded_process
from verificador_mcp.server import create_server, DEFAULT_CATALOG
from verificador_mcp.remediation.repository import read_source
from verificador_mcp.remediation.workflow import compare

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(DEFAULT_CATALOG)
ARGS = dict(target_id="demo", scope_id="qa", reference_set_id="demo", evidence_set_id="qa")


@pytest.fixture
def profile(tmp_path):
    shutil.copytree(ROOT/"examples/demo", tmp_path/"demo")
    return load_profile(tmp_path/"demo/target.toml")


def test_project_mcp_contract(profile):
    async def go():
        async with Client(create_server(profile)) as client:
            result = await client.call_tool("analyze_project_compliance", ARGS)
            doc = result.structured_content
            assert doc["decision"] == "blocked" and doc["technical_result"] == "fail"
            assert doc["automatic_closure"] is False
            assert set(doc["reports"]) == set(doc["modules"]) == {f"M{index:02}" for index in range(1, 13)}
            issues = {x["rule_id"]: x for x in doc["findings"]}
            assert issues["M02.CANARY_LEAK"]["locations"][-1] == "events.jsonl:1"
            assert "profile.py:7" in issues["M02.PERSONAL_DATA_IN_LOG_CALL"]["locations"]
            assert "sql.subscriptions.store.email" in issues["M01.PII_UNCATALOGED"]["observed"]
            assert issues["M09.ERASURE_ORPHAN_RISK"]["status"] == "review_required"
            assert issues["M05.NO_ROW_LEVEL_SECURITY"]["origin"] == "static_inspection"
            assert read_report(profile.reports_root, doc["report_id"]) == doc
            assert (await client.call_tool("analyze_project_compliance",dict(ARGS,scope_id="other"))).is_error
    asyncio.run(go())


@pytest.mark.parametrize("timestamp", ["timestamp", "@timestamp", "ts", "time"])
def test_json_timestamp_and_escaped_marker(profile, timestamp):
    data = json.dumps({timestamp:"2026-12-12T11:00:01-00:00","nested":["SYNTH_demo_contact"]})
    write(profile.evidence_input_root/"qa","events.jsonl",data.replace("_contact",r"\u005fcontact"))
    result, cases, _ = run_check(profile,CheckRequest(**ARGS),"M02",CAT)
    assert result.technical_result.value == "fail"
    assert any(c.status.value=="failed" and c.rule_id=="M02.CANARY_LEAK" for c in cases)


@pytest.mark.parametrize("sample", [b"\xff", b"{", b'{"ts":"bad"}', b'{"ts":"2026-01-01T00:00:00Z"}', b'{"ts":"2026-12-12T11:00:00Z","ts":"other"}'])
def test_corrupt_or_empty_window_never_passes(profile,sample):
    write(profile.evidence_input_root/"qa","events.jsonl",sample)
    _, cases, _ = run_check(profile,CheckRequest(**ARGS),"M02",CAT)
    assert not any(c.status.value=="passed" and c.rule_id=="M02.CANARY_LEAK" for c in cases)


def test_alias_reassignment_not_flagged(profile):
    write(profile.repository_root,"profile.py","def f(user):\n    value = user.email\n    value = 1\n    logger.info(value)\n")
    _, cs, _=run_check(profile,CheckRequest(**ARGS),"M02",CAT)
    assert not any(c.rule_id=="M02.PERSONAL_DATA_IN_LOG_CALL" and c.status.value=="review_required" for c in cs)


def test_migration_type_change(profile):
    with (profile.repository_root/"001.sql").open("a") as f:
        f.write("ALTER TABLE customers ALTER COLUMN email TYPE INTEGER;\n")
    _, cs, _=run_check(profile,CheckRequest(**ARGS),"M01",CAT)
    assert any(c.rule_id=="M01.FIELD_TYPE_CHANGED" and "integer" in c.observed for c in cs)


@pytest.mark.parametrize("text",["email,email\none,two\n","x,y\none\n","x\n","x\na,b\n"])
def test_incomplete_exports(tmp_path,text):
    ref = json.loads((ROOT/"examples/demo/references/demo.json").read_bytes())
    ref["M01"]["data_sources"]=[{"path":"a.csv","source_id":"export"}]
    p,q=make_target(tmp_path,reference=ref,evidence={"a.csv":text})
    _, cs, _=run_check(p,q,"M01",CAT)
    assert any(c.rule_id=="M01.PII_UNCATALOGED" and c.status.value=="inconclusive" for c in cs)


def test_no_credit_for_unread_records(tmp_path,monkeypatch):
    monkeypatch.setattr("verificador_mcp.checks.m01_inventory.MAX_RECORDS",1)
    ref=json.loads((ROOT/"examples/demo/references/demo.json").read_bytes())
    ref["M01"]["data_sources"]=[{"path":"a.csv","source_id":"export"}]
    p,q=make_target(tmp_path,reference=ref,evidence={"a.csv":"sku\n1\n2\n"})
    _,cs,_=run_check(p,q,"M01",CAT)
    assert any(c.reason=="cobertura parcial" for c in cs)


def test_snapshot_changed(profile, monkeypatch):
    from verificador_mcp.registry import get_check
    check = get_check("M01")
    original = check.inspect
    def change(ctx):
        original(ctx)
        write(profile.repository_root,"extra.py","x=1")
    monkeypatch.setattr(check,"inspect",change)
    _,_,ctx=run_check(profile,CheckRequest(**ARGS),"M01",CAT)
    assert ctx["artifact_digest_state"]=="unstable" and ctx["revision_blocked"]


def test_zero_deadline_prevents_check(profile, monkeypatch):
    from verificador_mcp.registry import get_check
    profile.check_timeout_s=0
    monkeypatch.setattr(get_check("M01"),"inspect",lambda ctx:pytest.fail("late action"))
    result,_,_=run_check(profile,CheckRequest(**ARGS),"M01",CAT)
    assert result.execution_status.value=="timed_out"


@pytest.mark.parametrize("channel", ["stdout","stderr"])
def test_process_cap(tmp_path,channel):
    with pytest.raises(OverflowError):
        bounded_process([sys.executable,"-c",f"import sys;sys.{channel}.write('x'*100000)"],5,tmp_path,os.environ.copy(),256)


def test_timeout_terminates_process(tmp_path):
    with pytest.raises(subprocess.TimeoutExpired):
        bounded_process([sys.executable,"-c","import time;time.sleep(2)"],0.1,tmp_path,os.environ.copy(),256)


def test_atomic_cleanup(tmp_path):
    rid = new_report_id()
    with pytest.raises(RuntimeError):
        with publication(tmp_path,rid) as out:
            write(out,"result.json",{})
            assert not (tmp_path/rid).exists()
            raise RuntimeError
    assert not (tmp_path/rid).exists()


@pytest.mark.parametrize("name",["result.json","cases.json","context.json","report.md"])
def test_integrity_and_scope(profile,name):
    result,_,_=run_check(profile,CheckRequest(**ARGS),"M01",CAT)
    with pytest.raises(ValueError):
        read_report(profile.reports_root,result.report_id,scopes=["unrelated"])
    with pytest.raises(ValueError):
        read_report(profile.reports_root,result.report_id,target="other")
    write(profile.reports_root/result.report_id,name,"{}")
    with pytest.raises(ValueError):
        read_report(profile.reports_root,result.report_id)


def test_junit_ignores_failed_fixture(tmp_path):
    path=write(tmp_path,"results.xml",'<testsuite><testcase name="test_T01_a"><properties><property name="rule_assertion" value="S|M02.CANARY_LEAK|passed"/></properties><failure/></testcase></testsuite>')
    labels, proof = junit_evidence([path])
    assert labels["T01"]=="fail" and not proof
    assert build_manifest(CAT,assertions=proof)["summary"]["rules_tested"]==0


def test_retest_log_requires_positive_sample(profile):
    def collect():
        r,_,_=run_check(profile,CheckRequest(**ARGS),"M02",CAT)
        return read_source(profile,profile.target_id,"qa",r.report_id)
    before=collect()
    log=profile.evidence_input_root/"qa/events.jsonl"
    ref=profile.reference_root/"demo.json"
    for replacement,expected in [("event-ok","improvement_observed"),("","indeterminate")]:
        write(log.parent,log.name,json.dumps({"ts":"2026-12-12T11:00:00Z","message":replacement}) if replacement else "")
        data=json.loads(ref.read_bytes())
        data["evidence_digests"][log.name]=hashlib.sha256(log.read_bytes()).hexdigest()
        write(ref.parent,ref.name,data)
        rows,_=compare(before,collect(),None)
        assert any(x.rule_id=="M02.CANARY_LEAK" and x.state==expected for x in rows)

