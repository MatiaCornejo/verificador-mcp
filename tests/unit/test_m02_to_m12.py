import hashlib
import json
from pathlib import Path

import pytest

from helpers import REV, envelope, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import CheckRequest, TechnicalResult as R
from verificador_mcp.runner import PolicyError, run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
CAN = "SYNTH_run1_case1"


def run(check, tmp, **kw):
    p, r = make_target(tmp, **kw)
    return run_check(p, r, check, CAT)[0]


def rules(res):
    return {f.rule_id for f in res.findings}


# --- M02 (T04) -------------------------------------------------------------
M02_REF = {"M02": {"canaries": [CAN], "sinks": [{"sink_id": "app", "path": "logs/app.log", "allowed": False}, {"sink_id": "audit", "path": "logs/audit.log", "allowed": True}]}}


def test_m02_canary_in_forbidden_sink_fails_T04(tmp_path):
    res = run("M02", tmp_path, reference=M02_REF, evidence={"logs/app.log": f"INFO user {CAN} created\n", "logs/audit.log": f"{CAN}\n"})
    assert res.technical_result is R.fail and "M02.CANARY_LEAK" in rules(res)


def test_m02_clean_sinks_pass(tmp_path):
    res = run("M02", tmp_path, reference=M02_REF, evidence={"logs/app.log": "INFO ok\n", "logs/audit.log": f"{CAN}\n"})
    assert res.technical_result is R.pass_


def test_m02_ambiguous_pattern_is_review_not_fail_T04(tmp_path):
    res = run("M02", tmp_path, reference=M02_REF, evidence={"logs/app.log": "contact a.b@gmail.com\n", "logs/audit.log": ""})
    assert res.technical_result is R.review_required
    assert "a.b@gmail.com" not in json.dumps(res.model_dump(mode="json"))


def test_m02_missing_sink_never_pass(tmp_path):
    res = run("M02", tmp_path, reference=M02_REF, evidence={"logs/audit.log": ""})
    assert res.technical_result is R.inconclusive


# --- M05 (T07) -------------------------------------------------------------
def authz(cases, ref=None):
    return dict(reference={"M05": {"deny_codes": DENY_CODES, **(ref or {"field_allowlist": {"user": ["id", "name"]}})}}, evidence={"authz-cases.json": envelope("M05", cases)})


GOOD_EFF = {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}
ALL_KINDS = [
    {"case_id": "a", "kind": "cross_subject", "status_code": 403, "effects": GOOD_EFF},
    {"case_id": "b", "kind": "cross_tenant", "status_code": 404, "effects": GOOD_EFF},
    {"case_id": "c", "kind": "field_overexposure", "resource": "user", "response_fields": ["id", "name"]},
    {"case_id": "d", "kind": "mass_assignment", "submitted_extra_fields": ["role"], "persisted_fields": ["name"], "response_fields": ["name"]},
    {"case_id": "e", "kind": "purpose_bypass", "status_code": 403, "effects": GOOD_EFF},
    {"case_id": "f", "kind": "stale_authorization", "status_code": 401, "effects": GOOD_EFF},
    {"case_id": "g", "kind": "positive_control", "status_code": 200, "own_data_returned": True},
]


DENY_CODES = {"read": {"cross_subject": 403, "cross_tenant": 404, "purpose_bypass": 403, "stale_authorization": 401}}
for sample in ALL_KINDS:
    if sample["kind"] == "positive_control":
        sample.update(actor="user_b", action="read", resource="order", tenant="t2")
    elif "effects" in sample:
        sample.update(actor="user_a", action="read", resource="order", positive_id="g", subject_a="user_a",
                      subject_b="user_b", tenant_a="t1", tenant_b="t2")


def test_m05_all_denied_passes(tmp_path):
    assert run("M05", tmp_path, **authz(ALL_KINDS)).technical_result is R.pass_


def test_m05_403_with_side_effect_fails_T07(tmp_path):
    cs = json.loads(json.dumps(ALL_KINDS))
    cs[0]["effects"]["db_writes"] = 1
    res = run("M05", tmp_path, **authz(cs))
    assert res.technical_result is R.fail and "M05.CROSS_SUBJECT_ACCESS" in rules(res)


def test_m05_cross_tenant_200_and_overexposure_and_mass_assignment(tmp_path):
    cs = json.loads(json.dumps(ALL_KINDS))
    cs[1].update(status_code=200, foreign_data_returned=True)
    cs[2]["response_fields"] = ["id", "name", "ssn"]
    cs[3]["persisted_fields"] = ["name", "role"]
    res = run("M05", tmp_path, **authz(cs))
    assert {"M05.CROSS_TENANT_ACCESS", "M05.FIELD_OVEREXPOSURE", "M05.MASS_ASSIGNMENT"} <= rules(res)


def test_m05_deny_all_fails_positive_control(tmp_path):
    cs = json.loads(json.dumps(ALL_KINDS))
    cs[-1].update(status_code=403, own_data_returned=False)
    res = run("M05", tmp_path, **authz(cs))
    assert res.technical_result is R.fail and "M05.POSITIVE_CONTROL" in rules(res)


def test_m05_missing_positive_control_never_pass(tmp_path):
    res = run("M05", tmp_path, **authz(ALL_KINDS[:-1]))
    assert res.technical_result is not R.pass_ and res.coverage.not_executed >= 1


def test_m05_403_without_effect_observation_is_inconclusive(tmp_path):
    cs = [{"case_id": "a", "kind": "cross_subject", "status_code": 403}]
    res = run("M05", tmp_path, **authz(cs))
    assert res.technical_result is not R.pass_ and res.coverage.inconclusive >= 1


def test_m05_other_revision_not_inherited_T17(tmp_path):
    p, r = make_target(tmp_path, reference={"M05": {}}, evidence={"authz-cases.json": envelope("M05", ALL_KINDS, revision="release-11")})
    res = run_check(p, r, "M05", CAT)[0]
    assert res.technical_result is not R.pass_ and any("release-11" in x for x in [c.observed for c in run_check(p, r, "M05", CAT)[1]])


def test_m05_missing_kind_is_not_executed_T15(tmp_path):
    res = run("M05", tmp_path, **authz(ALL_KINDS[:2]))
    assert res.technical_result is R.inconclusive and res.coverage.not_executed >= 1


# --- M06 (T08) -------------------------------------------------------------
M06_REF = {"M06": {"policy": {"allowed_principals": ["backup-svc"], "encrypted_required": True, "retention_days_max": 30, "rto_s": 3600}}}


def m06(cases):
    return dict(reference=M06_REF, evidence={"backup-cases.json": envelope("M06", cases)})


M06_OK = [
    {"case_id": "j", "kind": "backup_job", "observations": {"status": "success"}},
    {"case_id": "a", "kind": "backup_access", "observations": {"principals": ["backup-svc"]}},
    {"case_id": "p", "kind": "backup_policy", "observations": {"encrypted": True, "retention_days": 14}},
    {"case_id": "r", "kind": "restore_test", "observations": {"deleted_markers_served": [], "suppressions_applied_before_open": True, "duration_s": 600, "duration_origin": "reported"}},
]


def test_m06_ok(tmp_path):
    assert run("M06", tmp_path, **m06(M06_OK)).technical_result is R.pass_


def test_m06_failures_T08(tmp_path):
    bad = [
        {"case_id": "j", "kind": "backup_job", "observations": {"status": "failed"}},
        {"case_id": "a", "kind": "backup_access", "observations": {"principals": ["backup-svc", "dev"]}},
        {"case_id": "p", "kind": "backup_policy", "observations": {"encrypted": False, "retention_days": 90}},
        {"case_id": "r", "kind": "restore_test", "observations": {"deleted_markers_served": ["m1"], "duration_s": 9000, "duration_origin": "reported"}},
    ]
    res = run("M06", tmp_path, **m06(bad))
    assert {"M06.BACKUP_JOB_FAILED", "M06.EXCESSIVE_BACKUP_ACCESS", "M06.BACKUP_POLICY_MISMATCH", "M06.DELETED_DATA_RESTORED", "M06.RECOVERY_OBJECTIVE_MISSED"} <= rules(res)
    assert any("no midió" in f.observed for f in res.findings)  # medición reportada, no medida


# --- M07 (T09) -------------------------------------------------------------
M07_REF = {"M07": {"sources": ["db", "search"], "temporal_cases": [{"case_id": "t1", "expected_due": "2026-11-10"}]}}


def m07(cases):
    return dict(reference=M07_REF, evidence={"rights-cases.json": envelope("M07", cases)})


M07_OK = [
    {"case_id": "r", "kind": "receipt", "observations": {"received_at_before": "x", "received_at_after": "x", "folio_before": 1, "folio_after": 1}},
    {"case_id": "d", "kind": "delivery", "observations": {"contains_foreign_subject_data": False, "authenticated": True}},
    {"case_id": "t", "kind": "deadline", "observations": {"reference_case_id": "t1", "computed_due": "2026-11-10"}},
    {"case_id": "x", "kind": "right_execution", "observations": {"sources": {"db": True, "search": True}}},
]


def test_m07_ok(tmp_path):
    assert run("M07", tmp_path, **m07(M07_OK)).technical_result is R.pass_


def test_m07_failures_T09(tmp_path):
    bad = [
        {"case_id": "r", "kind": "receipt", "observations": {"received_at_before": "x", "received_at_after": "y"}},
        {"case_id": "d", "kind": "delivery", "observations": {"contains_foreign_subject_data": True, "authenticated": False}},
        {"case_id": "t", "kind": "deadline", "observations": {"reference_case_id": "t1", "computed_due": "2026-11-12"}},
        {"case_id": "x", "kind": "right_execution", "observations": {"sources": {"db": True, "search": False}}},
    ]
    res = run("M07", tmp_path, **m07(bad))
    assert {"M07.ORIGINAL_RECEIPT_CHANGED", "M07.THIRD_PARTY_DATA_EXPOSED", "M07.UNSAFE_DELIVERY", "M07.DEADLINE_CRITERION_FAILED", "M07.INCOMPLETE_RIGHT_EXECUTION"} <= rules(res)


def test_m07_deadline_without_approved_rule_is_pending(tmp_path):
    cs = [dict(M07_OK[2], observations={"reference_case_id": "zzz", "computed_due": "x"})] + M07_OK[:2] + M07_OK[3:]
    res = run("M07", tmp_path, **m07(cs))
    assert res.technical_result is R.review_required


# --- M08 (T10) -------------------------------------------------------------
TREAT = {"treatment_id": "T1", "purpose_id": "P1", "legal_basis_ref": "LB-1", "application": "crm", "scope": "clientes", "decision_required": True}
DEC = {"decision_id": "D1", "treatment_id": "T1", "application": "crm", "scope": "clientes", "date": "2026-10-01", "approver": "dpo", "reviewed_at": "2026-10-02"}
PRE = envelope("M08", [{"case_id": "p1", "kind": "precondition", "observations": {"status_code": 403, "effects": GOOD_EFF}},
                              {"case_id": "p2", "kind": "positive_control", "observations": {"status_code": 200, "effect_applied": True}}])


def m08(treat=TREAT, dec=DEC, pre=PRE):
    return dict(reference={"M08": {"treatments": [treat]}}, evidence={"decisions.json": [dec] if dec else [], "precondition-cases.json": pre})


def test_m08_coherent_links_pass_but_legal_pending_T10(tmp_path):
    res = run("M08", tmp_path, **m08())
    assert res.technical_result is R.pass_
    assert res.human_review_status.value == "pending" and res.legal_conclusion == "not_determined"


def test_m08_missing_decision_and_scope_mismatch(tmp_path):
    assert "M08.REQUIRED_DECISION_MISSING" in rules(run("M08", tmp_path / "a", **m08(dec=None)))
    assert "M08.DECISION_SCOPE_MISMATCH" in rules(run("M08", tmp_path / "b", **m08(dec=dict(DEC, scope="empleados"))))


def test_m08_missing_legal_basis_and_precondition_not_enforced(tmp_path):
    assert "M08.PURPOSE_REFERENCE_MISSING" in rules(run("M08", tmp_path / "a", **m08(treat=dict(TREAT, legal_basis_ref=""))))
    bad_pre = envelope("M08", [{"case_id": "p1", "kind": "precondition", "observations": {"status_code": 200}}])
    assert "M08.PRECONDITION_NOT_ENFORCED" in rules(run("M08", tmp_path / "b", **m08(pre=bad_pre)))


# --- M09 (T11) -------------------------------------------------------------
M09_REF = {"M09": {"copy_map": [{"copy_id": "db"}, {"copy_id": "cache"}]}}


def m09(cases):
    return dict(reference=M09_REF, evidence={"erasure-cases.json": envelope("M09", cases)})


M09_OK = [
    {"case_id": "1", "kind": "copy_state", "observations": {"copy_id": "db", "state": "deleted", "residual_accessible": False}},
    {"case_id": "2", "kind": "copy_state", "observations": {"copy_id": "cache", "state": "deleted", "residual_accessible": False}},
    {"case_id": "3", "kind": "receipt", "observations": {"reported_status": "completed"}},
    {"case_id": "4", "kind": "control_subject", "observations": {"control_intact": True}},
    {"case_id": "5", "kind": "restore", "observations": {"deleted_markers_served": []}},
    {"case_id": "6", "kind": "positive_control", "observations": {"permitted_access_ok": True}},
]


def test_m09_ok(tmp_path):
    assert run("M09", tmp_path, **m09(M09_OK)).technical_result is R.pass_


def test_m09_residual_false_completion_unaccounted_T11(tmp_path):
    bad = [
        {"case_id": "1", "kind": "copy_state", "observations": {"copy_id": "db", "state": "deleted", "residual_accessible": True}},
        {"case_id": "2", "kind": "copy_state", "observations": {"copy_id": "cache", "state": "pending_expiry", "residual_accessible": False}},
        {"case_id": "6", "kind": "copy_state", "observations": {"copy_id": "s3-export", "state": "deleted", "residual_accessible": True}},
        {"case_id": "3", "kind": "receipt", "observations": {"reported_status": "completed"}},
        {"case_id": "4", "kind": "control_subject", "observations": {"control_intact": False}},
        {"case_id": "5", "kind": "restore", "observations": {"deleted_markers_served": ["x"]}},
    ]
    res = run("M09", tmp_path, **m09(bad))
    assert {"M09.ACCESSIBLE_RESIDUAL", "M09.FALSE_COMPLETION", "M09.UNACCOUNTED_COPY", "M09.CONTROL_SUBJECT_AFFECTED", "M09.REACTIVATED_AFTER_RESTORE"} <= rules(res)


def test_m09_copy_without_state_is_inconclusive(tmp_path):
    res = run("M09", tmp_path, **m09(M09_OK[:1] + M09_OK[2:]))
    assert res.technical_result is not R.pass_


# --- M10 (T12) -------------------------------------------------------------
APPROVED = [{"destination_key": "api.stripe.com", "fields": ["amount"], "region": "us", "region_source": "documented"}]
M10_ENV = envelope("M10", [{"case_id": "o", "kind": "outbound", "observations": {"destination": "api.stripe.com", "fields": ["amount"]}},
                           {"case_id": "b", "kind": "blocking_test", "observations": {"blocked_before_send": True}}])


def m10(code, approved=APPROVED, env=M10_ENV):
    return dict(app={"src/p.py": code}, reference={"M10": {"approved": approved}}, evidence={"traffic-cases.json": env})


def test_m10_ok(tmp_path):
    assert run("M10", tmp_path, **m10("x='https://api.stripe.com/v1'\n")).technical_result is R.pass_


def test_m10_new_destination_scope_and_not_blocked_T12(tmp_path):
    env = envelope("M10", [{"case_id": "o", "kind": "outbound", "observations": {"destination": "api.stripe.com", "fields": ["amount", "email"]}},
                           {"case_id": "b", "kind": "blocking_test", "observations": {"blocked_before_send": False, "alert_after": True}}])
    res = run("M10", tmp_path, **m10("x='https://api.stripe.com/v1'\ny='https://ads.tracker.io/c'\n", env=env))
    assert {"M10.UNREGISTERED_DESTINATION", "M10.DESTINATION_SCOPE_MISMATCH", "M10.UNAPPROVED_DESTINATION_NOT_BLOCKED"} <= rules(res)
    assert any("detección, no prevención" in f.observed for f in res.findings)


def test_m10_location_not_inferred_from_ip_T12(tmp_path):
    ap = [dict(APPROVED[0], region="cl", region_source="inferred_ip")]
    res = run("M10", tmp_path, **m10("x='https://api.stripe.com/v1'\n", approved=ap))
    assert "M10.UNKNOWN_PROCESSING_LOCATION" in rules(res) and res.technical_result is R.review_required


# --- M11 (T13) -------------------------------------------------------------
M11_ENV_OK = envelope("M11", [
    {"case_id": "k", "kind": "key_rotation", "observations": {"old_data_readable": True, "new_data_readable": True}},
    {"case_id": "d", "kind": "decrypt_permission", "observations": {"unauthorized_decrypt_denied": True}},
    {"case_id": "t", "kind": "tamper", "observations": {"authenticated_encryption": True, "profile_authorizes_tamper": True, "tampered_rejected": True}},
    {"case_id": "s", "kind": "tls_report", "observations": {"version": "TLSv1.3", "certificate_valid": True}},
])
M11_REF = {"M11": {"tls_baseline": {"min_version": "TLSv1.2"}}}


def test_m11_ok(tmp_path):
    res = run("M11", tmp_path, app={"a.py": "import os\nkey = os.environ['K']\n"}, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
    assert res.technical_result is R.pass_, [f.model_dump() for f in res.findings]


def test_m11_secrets_redacted_and_ambiguous_review_T13(tmp_path):
    code = {"c.py": "AWS='AKIAABCDEFGHIJKLMNOP'\napi_key = \"s3cr3t-value-xyz\"\n", "k.pem": "-----BEGIN RSA PRIVATE KEY-----\nabc\n"}
    res = run("M11", tmp_path, app=code, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
    blob = json.dumps(res.model_dump(mode="json"))
    assert "AKIAABCDEFGHIJKLMNOP" not in blob and "s3cr3t-value-xyz" not in blob
    assert res.technical_result is R.fail and "M11.EMBEDDED_SECRET" in rules(res)


def test_m11_provided_tls_invalid_cert_and_old_version_T13(tmp_path):
    env = envelope("M11", [{"case_id": "s", "kind": "tls_report", "observations": {"error_kind": "certificate", "error": "self signed"}},
                           {"case_id": "o", "kind": "tls_report", "observations": {"version": "TLSv1", "certificate_valid": True}},
                           {"case_id": "k", "kind": "tamper", "observations": {"authenticated_encryption": True, "profile_authorizes_tamper": True, "tampered_rejected": False}}])
    res = run("M11", tmp_path, app={"a.py": "x=1\n"}, reference=M11_REF, evidence={"crypto-cases.json": env})
    assert {"M11.CERTIFICATE_INVALID", "M11.TLS_BASELINE_FAILED", "M11.CIPHERTEXT_TAMPER_ACCEPTED"} <= rules(res)


def test_m11_android_cleartext(tmp_path):
    mf = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:usesCleartextTraffic="true"/></manifest>'
    res = run("M11", tmp_path, app={"AndroidManifest.xml": mf}, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
    assert "M11.CLEARTEXT_OR_INSECURE_CLIENT" in rules(res)


# --- M12 (T14) -------------------------------------------------------------
ASSUME = [{"assumption_id": "A1", "category": "health", "applicability": "required", "scope": "app-salud", "decision_ref": "DEC-1"}]
ASSESS = {"assessments": [{"assessment_id": "E1", "assumption_id": "A1", "category": "health", "version": "1.0", "date": "2026-09-01", "approver": "dpo", "scope": "app-salud", "measure_ids": ["M1"]}],
          "measures": [{"measure_id": "M1", "test_case_id": "T1", "evidence_id": "EV1"}], "tests": [{"test_case_id": "T1"}], "evidence": [{"evidence_id": "EV1"}]}


def m12(assume=ASSUME, doc=ASSESS):
    return dict(reference={"M12": {"assumptions": assume}}, evidence={"assessments.json": doc})


def test_m12_complete_passes_with_human_pending(tmp_path):
    res = run("M12", tmp_path, **m12())
    assert res.technical_result is R.pass_ and res.human_review_status.value == "pending"


def test_m12_missing_scope_mismatch_and_broken_refs_T14(tmp_path):
    assert "M12.REQUIRED_ASSESSMENT_MISSING" in rules(run("M12", tmp_path / "a", **m12(doc={"assessments": []})))
    other = json.loads(json.dumps(ASSESS)); other["assessments"][0]["scope"] = "otra-app"
    assert "M12.ASSESSMENT_SCOPE_MISMATCH" in rules(run("M12", tmp_path / "b", **m12(doc=other)))
    broken = json.loads(json.dumps(ASSESS)); broken["tests"] = []
    assert "M12.MISSING_MEASURE_EVIDENCE" in rules(run("M12", tmp_path / "c", **m12(doc=broken)))


def test_m12_undecided_keeps_human_decision_T14(tmp_path):
    res = run("M12", tmp_path, **m12(assume=[dict(ASSUME[0], applicability="undecided")]))
    assert res.technical_result is R.review_required and "M12.UNRESOLVED_HUMAN_DECISION" in rules(res)


# --- política ---------------------------------------------------------------
def test_policy_rejects_unknown_target_and_disallowed_check(tmp_path):
    p, r = make_target(tmp_path)
    p2 = p.model_copy(update={"allowed_checks": ["M01"]})
    with pytest.raises(PolicyError):
        run_check(p2, r, "M02", CAT)
    with pytest.raises(PolicyError):
        run_check(p, r.model_copy(update={"target_id": "otro"}), "M01", CAT)
    with pytest.raises(PolicyError):
        run_check(p, r.model_copy(update={"reference_set_id": "../x"}), "M01", CAT)


def test_isolated_test_requires_enabled_profile(tmp_path):
    p, r = make_target(tmp_path)
    r2 = CheckRequest(**{**r.model_dump(), "mode": "isolated_test", "test_profile_id": "tp1"})
    with pytest.raises(PolicyError):
        run_check(p, r2, "M01", CAT)


def test_executed_by_verifier_declaration_is_downgraded_T16(tmp_path):
    env = envelope("M05", ALL_KINDS, origin="executed_by_verifier")
    res = run("M05", tmp_path, reference={"M05": {"field_allowlist": {"user": ["id", "name"]}}}, evidence={"authz-cases.json": env})
    assert res.evidence_origin.value == "provided_report"
    assert any("executed_by_verifier" in x for x in res.limitations)


def test_m08_precondition_deny_all_fails_positive_control(tmp_path):
    pre = envelope("M08", [{"case_id": "p1", "kind": "precondition", "observations": {"status_code": 403, "effects": GOOD_EFF}},
                           {"case_id": "p2", "kind": "positive_control", "observations": {"status_code": 403, "effect_applied": False}}])
    res = run("M08", tmp_path, **m08(pre=pre))
    assert res.technical_result is R.fail and "M08.POSITIVE_CONTROL" in rules(res)


def test_m08_missing_positive_control_never_pass(tmp_path):
    pre = envelope("M08", [{"case_id": "p1", "kind": "precondition", "observations": {"status_code": 403, "effects": GOOD_EFF}}])
    assert run("M08", tmp_path, **m08(pre=pre)).technical_result is not R.pass_


def test_m09_erasure_blocking_permitted_access_fails_positive_control(tmp_path):
    cs = M09_OK[:-1] + [{"case_id": "6", "kind": "positive_control", "observations": {"permitted_access_ok": False}}]
    res = run("M09", tmp_path, **m09(cs))
    assert res.technical_result is R.fail and "M09.POSITIVE_CONTROL" in rules(res)


def test_m09_missing_positive_control_never_pass(tmp_path):
    assert run("M09", tmp_path, **m09(M09_OK[:-1])).technical_result is not R.pass_


def test_m07_rectification_portability_idempotency(tmp_path):
    ref = {"M07": dict(M07_REF["M07"], export_fields=["name", "email"])}
    def go(cs):
        return run("M07", tmp_path, reference=ref, evidence={"rights-cases.json": envelope("M07", M07_OK + cs)})
    good = [{"case_id": "r1", "kind": "rectification", "observations": {"corrected_value": "B", "final_value": "B", "destination_down": True, "destination_state": "pending"}},
            {"case_id": "p1", "kind": "portability", "observations": {"exported_fields": ["name", "email"], "parseable": True, "authorized": True}},
            {"case_id": "i1", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 1}}]
    assert go(good).technical_result is R.pass_
    bad = [{"case_id": "r1", "kind": "rectification", "observations": {"corrected_value": "B", "final_value": "A", "destination_down": True, "destination_state": "done"}},
           {"case_id": "p1", "kind": "portability", "observations": {"exported_fields": ["name"], "parseable": True, "authorized": True}},
           {"case_id": "i1", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 2}}]
    res = go(bad)
    assert {"M07.RECTIFICATION_OVERWRITTEN", "M07.PORTABILITY_INCOMPLETE", "M07.RIGHT_NOT_IDEMPOTENT"} <= rules(res)


def test_m09_idempotency_rule(tmp_path):
    ok = {"case_id": "i", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 1}}
    bad = {"case_id": "i", "kind": "idempotency", "observations": {"effects_after_first": 1, "effects_after_repeat": 2}}
    assert run("M09", tmp_path / "a", **m09(M09_OK + [ok])).technical_result is R.pass_
    assert "M09.ERASURE_NOT_IDEMPOTENT" in rules(run("M09", tmp_path / "b", **m09(M09_OK + [bad])))


def test_m05_special_profile_and_age_exception(tmp_path):
    ref = {"field_allowlist": {"user": ["id", "name"]}, "special_profiles": ["minor"], "age_rule": {"min_age": 14, "exceptions": ["guardian"]}}
    good = ALL_KINDS + [{"case_id": "s", "kind": "special_profile", "observations": {"profile": "minor", "profile_missing": True, "effective_profile": "restricted"}},
                        {"case_id": "age_boundary-case", "kind": "age_boundary", "observations": {"age": 12, "allowed": True, "exception_applied": "guardian"}}]
    assert run("M05", tmp_path / "a", **authz(good, ref)).technical_result is R.pass_
    bad = ALL_KINDS + [{"case_id": "s", "kind": "special_profile", "observations": {"profile": "minor", "profile_missing": True, "effective_profile": "private"}},
                       {"case_id": "age_boundary-case", "kind": "age_boundary", "observations": {"age": 12, "allowed": True, "exception_applied": "invented"}}]
    res = run("M05", tmp_path / "b", **authz(bad, ref))
    assert {"M05.SPECIAL_PROFILE_INHERITED", "M05.AGE_RULE_VIOLATED"} <= rules(res)


# --- F10: evidencia de revisión, entornos, retest, reversión, repetibilidad ---
def m12cases(cases, ref=None):
    return dict(reference={"M12": ref or {}}, evidence={"m12-cases.json": envelope("M12", cases)})


def test_m12_release_evidence_rules_defective_and_correct(tmp_path):
    good = [
        {"case_id": "c1", "kind": "change_review", "observations": {"critical": True, "review_ref": "r1", "branch_protection_ref": "b1", "author": "a", "reviewer": "b"}},
        {"case_id": "f1", "kind": "finding_retest", "observations": {"findings": [{"id": "F1", "status": "fixed", "fix_ref": "x", "retest_ref": "y", "retest_result": "pass"}]}},
        {"case_id": "r1", "kind": "rollback_rehearsal", "observations": {"controls": ["db"], "version": "12", "irreversible_changes": [{"explanation": "drop col"}]}},
        {"case_id": "p1", "kind": "repeat_runs", "observations": {"runs": [{"run_id": "1", "inputs_digest": "d", "environment": "e", "tool_version": "1", "result": "pass"}, {"run_id": "2", "inputs_digest": "d", "environment": "e", "tool_version": "1", "result": "pass"}]}},
    ]
    res = run("M12", tmp_path / "g", **m12cases(good))
    assert not rules(res) & {"M12.CHANGE_REVIEW_EVIDENCE_MISSING", "M12.FINDING_RETEST_UNLINKED",
                             "M12.ROLLBACK_EVIDENCE_INCOMPLETE", "M12.REPEATABILITY_UNDOCUMENTED"}
    bad = [
        {"case_id": "c1", "kind": "change_review", "observations": {"critical": True, "author": "a", "reviewer": "a"}},
        {"case_id": "f1", "kind": "finding_retest", "observations": {"findings": [{"id": "F1", "status": "fixed"}, {"id": "F2", "status": "exception", "presented_as_compliant": True}]}},
        {"case_id": "r1", "kind": "rollback_rehearsal", "observations": {"version": "12", "irreversible_changes": [{}]}},
        {"case_id": "p1", "kind": "repeat_runs", "observations": {"runs": [{"run_id": "1", "inputs_digest": "d", "environment": "e", "tool_version": "1", "result": "pass"}, {"run_id": "2", "inputs_digest": "d", "environment": "e", "tool_version": "1", "result": "fail"}]}},
    ]
    res = run("M12", tmp_path / "b", **m12cases(bad))
    assert {"M12.CHANGE_REVIEW_EVIDENCE_MISSING", "M12.FINDING_RETEST_UNLINKED",
            "M12.ROLLBACK_EVIDENCE_INCOMPLETE", "M12.REPEATABILITY_UNDOCUMENTED"} <= rules(res)


def test_m12_repeat_runs_without_identification_is_inconclusive(tmp_path):
    cs = [{"case_id": "p", "kind": "repeat_runs", "observations": {"runs": [{"run_id": "1", "result": "pass"}]}}]
    res = run("M12", tmp_path, **m12cases(cs))
    assert res.technical_result is not R.pass_ and "M12.REPEATABILITY_UNDOCUMENTED" in rules(res)


def test_m11_environment_credentials_shared(tmp_path):
    def go(envs, d):
        cs = [{"case_id": "e", "kind": "env_separation", "observations": {"environments": envs}}]
        return run("M11", tmp_path / d, reference={"M11": {}}, evidence={"crypto-cases.json": envelope("M11", cs)})
    assert "M11.ENVIRONMENT_CREDENTIALS_SHARED" in rules(go([{"credential_ref": "k"}, {"credential_ref": "k"}], "b"))
    assert "M11.ENVIRONMENT_CREDENTIALS_SHARED" not in rules(go([{"credential_ref": "k1"}, {"credential_ref": "k2"}], "g"))
    assert "M11.ENVIRONMENT_CREDENTIALS_SHARED" in rules(go([{"credential_ref": "k1"}, {}], "i"))


# --- M03/M04/M08: archivos con envoltura ligados a revisión/alcance (otra revisión no se hereda) ---
def wrap(items, revision=REV, scope="scope1"):
    return {"artifact_revision": revision, "scope_id": scope, "items": items}


def test_m08_decisions_wrapped_current_revision_passes_other_revision_does_not(tmp_path):
    ok = m08()
    ok["evidence"]["decisions.json"] = wrap([DEC])
    assert run("M08", tmp_path / "a", **ok).technical_result is R.pass_
    old = m08()
    old["evidence"]["decisions.json"] = wrap([DEC], revision="release-11")
    res = run("M08", tmp_path / "b", **old)
    assert res.technical_result is not R.pass_ and "M08.REQUIRED_DECISION_MISSING" in rules(res)
    other_scope = m08()
    other_scope["evidence"]["decisions.json"] = wrap([DEC], scope="otro")
    assert run("M08", tmp_path / "c", **other_scope).technical_result is not R.pass_


def test_m03_provenance_other_revision_is_inconclusive(tmp_path):
    t = "id,email\n1,a@example.com\n"
    digest = "sha256:" + hashlib.sha256(t.encode()).hexdigest()
    ref = {"M03": {"datasets": [{"dataset_id": "syn", "path": "syn.csv"}], "required_safeguards": []}}
    prov = [{"dataset_id": "syn", "sha256": digest, "provenance": "synthetic"}]
    good = run("M03", tmp_path / "a", reference=ref, evidence={"provenance.json": wrap(prov), "syn.csv": t})
    assert good.technical_result is R.pass_
    old = run("M03", tmp_path / "b", reference=ref, evidence={"provenance.json": wrap(prov, revision="release-11"), "syn.csv": t})
    assert old.technical_result is not R.pass_ and "M03.PROVENANCE_UNKNOWN" in rules(old)


def test_m04_credentials_other_revision_is_inconclusive(tmp_path):
    argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNo"
    ref = {"M04": {"baseline": {"argon2": {"m_min": 19456, "t_min": 2, "p_min": 1}, "bcrypt": {"cost_min": 10}}, "synthetic_passwords": {}}}
    cur = run("M04", tmp_path / "a", reference=ref, evidence={"credentials.json": wrap([{"user": "alice", "stored": argon}])})
    old = run("M04", tmp_path / "b", reference=ref, evidence={"credentials.json": wrap([{"user": "alice", "stored": argon}], revision="release-11")})
    assert cur.technical_result is R.pass_
    assert old.technical_result is not R.pass_ and "M04.UNKNOWN_CREDENTIAL_FORMAT" in rules(old)


# --- Otra revisión / otro alcance / otro check: ningún archivo de casos hereda conclusión (T17) ---
ENVELOPES = [("M02", "observability-cases.json"), ("M05", "authz-cases.json"), ("M06", "backup-cases.json"), ("M07", "rights-cases.json"),
             ("M08", "consent-cases.json"), ("M08", "precondition-cases.json"), ("M09", "erasure-cases.json"), ("M10", "traffic-cases.json"),
             ("M11", "crypto-cases.json"), ("M12", "m12-cases.json")]


@pytest.mark.parametrize("check,fname", ENVELOPES)
@pytest.mark.parametrize("variant", ["revision", "scope", "check"])
def test_every_case_file_rejects_other_revision_scope_or_check(tmp_path, check, fname, variant):
    kw = {"revision": {"revision": "release-11"}, "scope": {"scope": "otro"}}.get(variant, {})
    env = envelope("M01" if variant == "check" and check != "M01" else check, [{"case_id": "x", "kind": "positive_control", "observations": {}}], **kw)
    p, r = make_target(tmp_path, reference={check: {}}, evidence={fname: env})
    res, cases, _ = run_check(p, r, check, CAT)
    assert res.technical_result is not R.pass_
    assert any(fname in (c.observed or c.reason or "") for c in cases)
    assert not any(c.status.value == "passed" and c.rule_id.endswith("POSITIVE_CONTROL") for c in cases)


def test_m05_matrix_requires_a_case_per_combination(tmp_path):
    matrix = [{"matrix_id": "m1", "kind": "cross_subject", "actor": "user_a", "resource": "order"},
              {"matrix_id": "m2", "kind": "cross_tenant", "actor": "user_a", "tenant": "t2"}]
    ref = {"field_allowlist": {"user": ["id", "name"]}, "matrix": matrix}
    cs = [dict(c) for c in ALL_KINDS]
    cs[0].update(matrix_id="m1", actor="user_a", resource="order")
    cs[1].update(matrix_id="m2", actor="user_a", tenant="t2")
    assert run("M05", tmp_path / "a", **authz(cs, ref)).technical_result is R.pass_
    missing = [dict(c) for c in cs]
    del missing[1]["matrix_id"]
    res = run("M05", tmp_path / "b", **authz(missing, ref))
    assert res.technical_result is not R.pass_ and "M05.MATRIX_NOT_COVERED" in rules(res)
    wrong = [dict(c) for c in cs]
    wrong[0]["actor"] = "admin"
    assert run("M05", tmp_path / "c", **authz(wrong, ref)).technical_result is not R.pass_


# --- Reglas adicionales del manual: redirect (C24), geolocalización (C22), biometría (C19), rectificación en destinos (C07/C25) ---
def test_m10_redirect_to_foreign_destination(tmp_path):
    def go(final, d):
        env = envelope("M10", M10_ENV["cases"] + [{"case_id": "r", "kind": "redirect", "observations": {"final_destination": final}}])
        return run("M10", tmp_path / d, **m10("x='https://api.stripe.com/v1'\n", env=env))
    assert go("api.stripe.com", "a").technical_result is R.pass_
    assert "M10.REDIRECT_TO_FOREIGN_DESTINATION" in rules(go("evil.example", "b"))
    assert go("", "c").technical_result is not R.pass_


def test_m08_geolocation_limits_come_from_operator(tmp_path):
    good = {"case_id": "g", "kind": "geolocation", "observations": {"precision_m": 500, "interval_s": 600, "background_collection": False, "alternative_path_after_refusal": True}}
    bad = {"case_id": "g", "kind": "geolocation", "observations": {"precision_m": 5, "interval_s": 1, "background_collection": True, "alternative_path_after_refusal": False}}
    def go(case, ref, d):
        kw = m08()
        kw["reference"]["M08"].update(ref)
        kw["evidence"]["consent-cases.json"] = envelope("M08", [case])
        return run("M08", tmp_path / d, **kw)
    lim = {"geolocation": {"max_precision_m": 100, "min_interval_s": 60}}
    assert "M08.GEOLOCATION_EXCEEDS_PURPOSE" not in rules(go(good, lim, "a"))
    assert "M08.GEOLOCATION_EXCEEDS_PURPOSE" in rules(go(bad, lim, "b"))
    nolim = go(good, {}, "c")
    assert nolim.technical_result is not R.pass_ and "M08.GEOLOCATION_EXCEEDS_PURPOSE" in rules(nolim)


def test_m05_biometric_alternative_and_template(tmp_path):
    # Cierre v1.0 (fase 1): el caso favorable debe observar también respuestas y logs; sin ellos queda `inconclusive` (M05-V58)
    ok = ALL_KINDS + [{"case_id": "biometric-case", "kind": "biometric", "observations": {"alternative_path_works": True, "template_in_response": False, "template_in_logs": False}}]
    bad = ALL_KINDS + [{"case_id": "biometric-case", "kind": "biometric", "observations": {"alternative_path_works": False, "template_in_response": True}}]
    assert run("M05", tmp_path / "a", **authz(ok)).technical_result is R.pass_
    assert "M05.BIOMETRIC_CONTROL_FAILED" in rules(run("M05", tmp_path / "b", **authz(bad)))


def test_m07_rectification_not_propagated_to_other_destination(tmp_path):
    ref = {"M07": M07_REF["M07"]}
    obs = {"corrected_value": "B", "final_value": "B", "destinations": {"search": "stale"}}
    res = run("M07", tmp_path, reference=ref, evidence={"rights-cases.json": envelope("M07", M07_OK + [{"case_id": "rectification-case", "kind": "rectification", "observations": obs}])})
    assert "M07.RECTIFICATION_OVERWRITTEN" in rules(res)


# --- evidencia no aportada != evidencia aportada sin lo exigido ---------------------
def test_m08_absent_decisions_file_is_inconclusive_not_failed(tmp_path):
    absent = dict(reference={"M08": {"treatments": [TREAT]}}, evidence={"precondition-cases.json": PRE})
    res = run("M08", tmp_path / "a", **absent)
    (f,) = [x for x in res.findings if x.rule_id == "M08.REQUIRED_DECISION_MISSING"]
    assert f.status == "insufficient_evidence" and res.technical_result is not R.pass_
    present_empty = run("M08", tmp_path / "b", **m08(dec=None))
    (g,) = [x for x in present_empty.findings if x.rule_id == "M08.REQUIRED_DECISION_MISSING"]
    assert g.status == "confirmed_technical_failure"


def test_m12_absent_assessments_file_is_inconclusive_not_failed(tmp_path):
    res = run("M12", tmp_path / "a", reference={"M12": {"assumptions": ASSUME}}, evidence={})
    (f,) = [x for x in res.findings if x.rule_id == "M12.REQUIRED_ASSESSMENT_MISSING"]
    assert f.status == "insufficient_evidence"
    empty = run("M12", tmp_path / "b", **m12(doc={"assessments": []}))
    (g,) = [x for x in empty.findings if x.rule_id == "M12.REQUIRED_ASSESSMENT_MISSING"]
    assert g.status == "confirmed_technical_failure"


def test_m11_env_reference_is_not_a_secret_but_literal_value_is(tmp_path):
    ok = {"platform/config.toml": '[auth.external.apple]\nsecret = "env(AUTH_EXTERNAL_APPLE_SECRET)"\ntoken = "env(TWILIO_TOKEN)"\n'}
    res = run("M11", tmp_path / "a", app=ok, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
    assert "M11.EMBEDDED_SECRET" not in {f.rule_id for f in res.findings}
    bad = {"platform/config.toml": '[auth.external.apple]\nsecret = "real-literal-value-123"\n'}
    res = run("M11", tmp_path / "b", app=bad, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
    assert "M11.EMBEDDED_SECRET" in {f.rule_id for f in res.findings}
    # una referencia con texto añadido no es sólo una referencia: se sigue marcando
    mixed = {"platform/config.toml": 'secret = "env(X)-and-a-literal-tail"\n'}
    res = run("M11", tmp_path / "c", app=mixed, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
    assert "M11.EMBEDDED_SECRET" in {f.rule_id for f in res.findings}


def test_m11_scans_key_files_dart_env_variants_and_extensionless_configs(tmp_path):
    """Archivos que antes no se leían: .pem, .dart, .env.local, Dockerfile."""
    for name, body in (("keys/id.pem", "-----BEGIN RSA PRIVATE KEY-----\nabc\n"),
                       ("lib/api.dart", "const awsKey = 'AKIAABCDEFGHIJKLMNOP';\n"),
                       (".env.local", 'API_KEY="real-literal-value-123"\n'),
                       ("Dockerfile", 'ENV TOKEN="real-literal-value-456"\n')):
        res = run("M11", tmp_path / name.replace("/", "_"), app={name: body}, reference=M11_REF, evidence={"crypto-cases.json": M11_ENV_OK})
        assert "M11.EMBEDDED_SECRET" in {f.rule_id for f in res.findings}, name
