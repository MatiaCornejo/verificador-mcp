"""Triage humano aportado: falsos positivos y excepciones (SPEC §27.1; propuesta, tabla de estados y pendiente 5)."""
from datetime import date

from helpers import REV, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import HumanReviewStatus as H, TechnicalResult as R
from verificador_mcp.runner import run_check
from verificador_mcp.triage import evaluate_item
from pathlib import Path

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
REF = {"M11": {"tls_baseline": {"min_version": "TLSv1.2"}}}
APP_CAND = {"c.py": 'api_key = "s3cr3t-value-xyz"\n'}          # candidato ambiguo => review_required
APP_FAIL = {"k.pem": "-----BEGIN RSA PRIVATE KEY-----\nabc\n"}  # secreto fuerte (.pem ahora se lee) => failed
OK = {"decision": "false_positive", "reviewer": "ana", "date": "2026-10-01", "justification": "valor de ejemplo en la documentación"}


def item(ref_rule="M11.EMBEDDED_SECRET", locator="c.py", **kw):
    d = dict(OK, finding_ref={"rule_id": ref_rule, "locator": locator})
    d.update(kw)
    return d


def wrap(items, revision=REV, scope="scope1"):
    return {"artifact_revision": revision, "scope_id": scope, "items": items}


def go(tmp, items, app=APP_CAND, doc=None):
    ev = {"triage.json": doc if doc is not None else wrap(items)}
    p, r = make_target(tmp, app=app, reference=REF, evidence=ev)
    return run_check(p, r, "M11", CAT)


def secret_findings(res):
    return [f for f in res.findings if f.rule_id == "M11.EMBEDDED_SECRET"]


def test_valid_false_positive_stays_visible_and_does_not_change_technical_result(tmp_path):
    base, _, _ = go(tmp_path / "a", [])
    res, cases, _ = go(tmp_path / "b", [item()])
    assert res.technical_result is base.technical_result is R.review_required  # sin cambio técnico
    (f,) = secret_findings(res)
    assert f.review and f.review.status == "valid" and f.review.human_review_status == "provided_review_unverified"
    assert res.human_review_status is H.provided_review_unverified
    assert any("sin verificar" in x for x in res.limitations)


def test_expired_or_incomplete_reviews_count_as_not_reviewed(tmp_path):
    res, _, _ = go(tmp_path / "a", [item(decision="accepted_exception", decision_ref="DEC-1", expires_on="2020-01-01")])
    assert secret_findings(res)[0].review.status == "expired" and res.human_review_status is H.pending
    res, _, _ = go(tmp_path / "b", [item(justification="")])
    assert secret_findings(res)[0].review.status == "invalid" and res.human_review_status is H.pending
    res, _, _ = go(tmp_path / "c", [item(decision="not_applicable")])  # exige decision_ref y expires_on
    assert secret_findings(res)[0].review.status == "invalid"


def test_confirmed_failure_stays_fail_even_with_accepted_exception(tmp_path):
    exc = item(locator="k.pem", decision="accepted_exception", decision_ref="DEC-2", expires_on="2999-01-01")
    res, _, _ = go(tmp_path, [exc], app=APP_FAIL)
    assert res.technical_result is R.fail
    f = secret_findings(res)[0]
    assert f.status == "confirmed_technical_failure" and f.review.status == "valid"


def test_triage_needs_envelope_revision_and_a_locator(tmp_path):
    res, _, _ = go(tmp_path / "a", None, doc=[item()])  # lista simple: no acredita la revisión
    assert secret_findings(res)[0].review is None and any("envoltura" in x for x in res.limitations)
    res, _, _ = go(tmp_path / "b", [item()], doc=wrap([item()], revision="otra-revision"))
    assert secret_findings(res)[0].review is None and any("triage.json no se aplicó" in x for x in res.limitations)
    res, _, _ = go(tmp_path / "c", [item(locator="")])  # sin localizador no se oculta toda la regla
    assert secret_findings(res)[0].review is None


def test_evaluate_item_edges():
    today = date(2026, 10, 23)
    assert evaluate_item(dict(OK), today).status == "valid"
    assert evaluate_item(dict(OK, expires_on="2026-10-23"), today).status == "valid"   # vence al final del día
    assert evaluate_item(dict(OK, expires_on="2026-10-22"), today).status == "expired"
    assert "date no es YYYY-MM-DD" in evaluate_item(dict(OK, date="ayer"), today).problems
