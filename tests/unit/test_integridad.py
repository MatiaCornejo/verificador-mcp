"""Contratos P0 sobre muestras locales. No se contactan destinos externos."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from helpers import make_target, write, envelope
from verificador_mcp.checks.base import SKIP_DIRS
from verificador_mcp.checks.m05_authorization import isolation_problem
from verificador_mcp.config import ProbeTarget
from verificador_mcp.contracts import SurfaceRequest
from verificador_mcp.probes.http_cases import _authorized_target, ProbeAccessError
from verificador_mcp.redaction import redact
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import run_check
from verificador_mcp.surface import run_surface_coverage
from verificador_mcp.catalog import Catalog
from pathlib import Path

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs/CATALOGO_VALIDACIONES_MCP.json")
REF = {"deny_codes": {"read": {"cross_subject": 403}}}
NEG = dict(case_id="n", kind="cross_subject", subject_a="A", subject_b="B", actor="A",
           action="read", resource="order-1", surface="api", positive_id="p", status_code=403,
           effects=dict(db_writes=0, queue_messages=0, external_calls=0, exports=0))
POS = dict(case_id="p", kind="positive_control", actor="B", action="read", resource="order-1",
           surface="api", status_code=200, own_data_returned=True)


@pytest.mark.parametrize("negative,positive", [
    (dict(subject_a=None), {}), (dict(subject_b="A"), {}), (dict(actor="C"), {}),
    (dict(status_code=404), {}), (dict(positive_id="unknown"), {}), ({}, dict(actor="C")),
    ({}, dict(resource="other")), ({}, dict(action="write")), ({}, dict(surface="web")),
    ({}, dict(own_data_returned=False)), ({}, dict(status_code=403)),
])
def test_denial_needs_matching_success(negative, positive):
    assert isolation_problem(NEG, [POS], REF) is None
    assert isolation_problem(dict(NEG, **negative), [dict(POS, **positive)], REF)


@pytest.mark.parametrize("key", ["profile", "endpoint", "probe", "method"])
def test_http_intersection_denies_unapproved(key):
    perms = {"profile": {"endpoint": {"probe": ["GET"]}}}
    ctx = SimpleNamespace(profile=SimpleNamespace(http_permissions=perms),
                          request=SimpleNamespace(test_profile_id="profile"))
    target = ProbeTarget(id="endpoint", base_url="https://invalid.test", allowed_methods=["GET","POST"])
    probe = SimpleNamespace(probe_id="probe")
    assert _authorized_target(ctx, target, probe).allowed_methods == ["GET"]
    if key == "profile":
        ctx.request.test_profile_id = "other"
    if key == "endpoint":
        target.id = "other"
    if key == "probe":
        probe.probe_id = "other"
    if key == "method":
        target.allowed_methods = ["POST"]
    with pytest.raises(ProbeAccessError):
        _authorized_target(ctx, target, probe)


def test_surface_assignment_requires_explicit_link(tmp_path):
    p, q = make_target(tmp_path, reference={"M05": REF},
                       evidence={"authz-cases.json": envelope("M05", [NEG, POS])})
    req = SurfaceRequest(**q.model_dump())
    p.surface_assertions = {"API02": {"ownership": {"M05.CROSS_SUBJECT_ACCESS": ["n"]}}}
    rows = run_surface_coverage(p, req, CAT)["surfaces"]
    assert [r["surface_id"] for r in rows if r["technical_result"] == "pass"] == ["API02"]
    p.surface_assertions["API02"]["second"] = {"M05.CROSS_SUBJECT_ACCESS": ["missing"]}
    row = next(r for r in run_surface_coverage(p, req, CAT)["surfaces"] if r["surface_id"] == "API02")
    assert row["technical_result"] == "inconclusive"
    assert row["assertions_pending"] == ["second"] and not row["evidence_sufficient"]


def test_document_origin_and_external_digest(tmp_path):
    data = envelope("M05", [NEG, POS])
    p, q = make_target(tmp_path, reference={"M05": REF}, evidence={"authz-cases.json":data})
    evidence = p.evidence_input_root / "ev1" / "authz-cases.json"
    ref = {"M05": REF, "artifact_revision":"release-12",
           "artifact_digest":tree_digest(p.repository_root, SKIP_DIRS)["sha256"],
           "evidence_digests":{"authz-cases.json":hashlib.sha256(evidence.read_bytes()).hexdigest()}}
    write(p.reference_root, "ref1.json", ref)
    res, _, _ = run_check(p, q, "M05", CAT)
    assert "EXTERNAL_DIGEST_UNVERIFIED" not in res.acceptance_blockers
    evidence.write_bytes(evidence.read_bytes() + b" ")
    res, _, ctx = run_check(p, q, "M05", CAT)
    assert ctx["revision_blocked"] and "EXTERNAL_DIGEST_UNVERIFIED" in res.acceptance_blockers


@pytest.mark.parametrize("name", ["token","apiKey","access_token","clientSecret","password","authorization","stored"])
def test_structured_output_preserves_json(name):
    raw = json.dumps({"rows":[{name:["SYNTHETIC marker", {"nested":"SYNTHETIC"}], "count":3}]})
    cleaned = redact(raw)
    assert "SYNTHETIC" not in cleaned
    assert json.loads(cleaned)["rows"][0]["count"] == 3


def test_form_and_event_are_located(tmp_path):
    p,q = make_target(tmp_path, app={"x.html":'<form id="contact"><input name="plan"></form>',
                                   "jobs.py": "producer.send('users', {'tier': 1})"})
    _, cases, _ = run_check(p,q,"M01",CAT)
    text = " ".join(c.observed or "" for c in cases if c.status.value=="review_required")
    assert "contact.plan" in text and "users.tier" in text


def test_migration_counts_do_not_close_legacy_finding(tmp_path):
    p,q = make_target(tmp_path, app={"auth.py":"stored = legacy_md5(password)"},
        reference={"M04":{"migration_required":True}},
        evidence={"migration.json":dict(scope_id="scope1",artifact_revision="release-12",items=[dict(before=5,remaining=0)])})
    res, cases, _ = run_check(p,q,"M04",CAT)
    assert res.technical_result.value == "fail"
    assert any(c.source_case_id=="migration" and c.status.value=="review_required" for c in cases)



@pytest.mark.parametrize("second,status", [("same","failed"),("distinct","passed"),("duplicate","inconclusive")])
def test_salt_comparison_uses_salt_and_user(tmp_path, second, status):
    first = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YWJj"
    other = first.replace("YWJj","ZGVm")
    if second != "same":
        other = other.replace("c29tZXNhbHQ","b3RoZXJzYWx0")
    creds = [dict(user="A",group="g",stored=first),
             dict(user="A" if second=="duplicate" else "B",group="g",stored=other)]
    p,q = make_target(tmp_path, evidence={"credentials.json":creds})
    _, cases, _ = run_check(p,q,"M04",CAT)
    assert [c.status.value for c in cases if c.rule_id=="M04.SALT_REUSE"] == [status]


def test_report_and_artifact_are_sanitized(tmp_path):
    from verificador_mcp.reporting import write_report, read_report
    from verificador_mcp.server import _guard
    p,q = make_target(tmp_path)
    result, cases, ctx = run_check(p,q,"M01",CAT,write=False)
    marker = "SYNTHETIC PRIVATE VALUE"
    obj = {"nested":[{"token":marker}]}
    result.limitations.append(json.dumps(obj))
    folder = write_report(p.reports_root,result,cases,ctx,artifacts={"sample.json":json.dumps(obj).encode()})
    for path in folder.rglob("*"):
        if path.is_file():
            content = path.read_text(encoding="utf8")
            assert marker not in content
            if path.suffix==".json":
                json.loads(content)
    assert marker not in json.dumps(_guard(lambda:obj))
    assert marker not in json.dumps(read_report(p.reports_root,result.report_id))


def test_blocked_tls_does_not_call_adapter(tmp_path,monkeypatch):
    def forbidden(*args,**kwargs):
        pytest.fail("se llamó a una sonda sin autorización")
    monkeypatch.setattr("verificador_mcp.checks.m11_crypto.probe_tls",forbidden)
    p,q=make_target(tmp_path,reference={"M11":{"endpoints":[{"host":"local.invalid"}]}},
                    active_tests=True,test_profiles=["p"])
    p.tls_permissions={}
    _,cases,_=run_check(p,q,"M11",CAT)
    assert any(c.reason=="destino TLS no autorizado" for c in cases)

