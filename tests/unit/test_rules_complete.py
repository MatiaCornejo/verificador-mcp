"""Prueba directa de cada regla: caso defectuoso detectado y caso correcto no señalado (T19)."""
import json
from pathlib import Path

from helpers import REV, envelope, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import TechnicalResult as R
from verificador_mcp.runner import run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
EFF0 = {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}


def run(check, tmp, **kw):
    p, r = make_target(tmp, **kw)
    return run_check(p, r, check, CAT)[0]


def rules(res, *statuses):
    return {f.rule_id for f in res.findings if not statuses or f.status in statuses}


def has_case(tmp, check, rule_id, **kw):
    p, r = make_target(tmp, **kw)
    _, cases, _ = run_check(p, r, check, CAT)
    return [c for c in cases if c.rule_id == rule_id]


# --- M01 --------------------------------------------------------------------
SCHEMA = {"$schema": "x", "type": "object", "properties": {"email": {"type": "string"}}}
INV1 = {"component": "user", "operation": "schema", "direction": "data", "field_path": "email", "type": "string", "classification": "p", "purpose": "P", "owner": "o"}


def test_m01_unregistered_destination_direct(tmp_path):
    res = run("M01", tmp_path, app={"user.schema.json": SCHEMA, "a.py": "u='https://x.tracker.io/a'\n"}, reference={"M01": {"inventory": [INV1], "destinations": []}})
    assert "M01.UNREGISTERED_DESTINATION" in rules(res)
    ok = run("M01", tmp_path / "b", app={"user.schema.json": SCHEMA, "a.py": "u='https://x.tracker.io/a'\n"}, reference={"M01": {"inventory": [INV1], "destinations": [{"destination_key": "*.tracker.io", "purpose": "p", "owner": "o"}]}})
    assert "M01.UNREGISTERED_DESTINATION" not in rules(ok)


def test_m01_field_removed_and_type_changed(tmp_path):
    removed = run("M01", tmp_path / "a", app={"user.schema.json": {"type": "object", "properties": {}}, "a.py": ""}, reference={"M01": {"inventory": [INV1]}})
    assert "M01.FIELD_REMOVED" in rules(removed)
    changed = run("M01", tmp_path / "b", app={"user.schema.json": {"type": "object", "properties": {"email": {"type": "integer"}}}}, reference={"M01": {"inventory": [INV1]}})
    assert "M01.FIELD_TYPE_CHANGED" in rules(changed)


# --- M02 --------------------------------------------------------------------
def test_m02_audit_tampering_and_sink_unavailable(tmp_path):
    ev = {"observability-cases.json": envelope("M02", [{"case_id": "a", "kind": "audit_tamper", "observations": {"modification_attempt_succeeded": True}}])}
    assert "M02.AUDIT_TAMPERING" in rules(run("M02", tmp_path / "a", reference={"M02": {}}, evidence=ev))
    ok = {"observability-cases.json": envelope("M02", [{"case_id": "a", "kind": "audit_tamper", "observations": {"modification_attempt_succeeded": False}}])}
    assert not has_case(tmp_path / "b", "M02", "M02.AUDIT_TAMPERING", reference={"M02": {}}, evidence=ok)[0].status.value == "failed"
    res = run("M02", tmp_path / "c", reference={"M02": {"sinks": [{"sink_id": "x", "path": "logs/none.log", "allowed": False}]}}, evidence={"other.txt": ""})
    assert "M02.SINK_UNAVAILABLE" in rules(res) and res.technical_result is R.inconclusive


def test_m02_ambiguous_pattern_direct(tmp_path):
    res = run("M02", tmp_path, reference={"M02": {"canaries": [], "sinks": [{"sink_id": "x", "path": "l.log", "allowed": False}]}}, evidence={"l.log": "token=abcdef123456\n"})
    assert "M02.AMBIGUOUS_PATTERN" in rules(res, "candidate_requires_review")


# --- M03 / M04 --------------------------------------------------------------
def test_m03_provenance_unknown_direct(tmp_path):
    import hashlib
    t = "x"
    res = run("M03", tmp_path, reference={"M03": {"datasets": [{"dataset_id": "d", "path": "d.csv"}]}}, evidence={"d.csv": t, "provenance.json": []})
    assert "M03.PROVENANCE_UNKNOWN" in rules(res)


def test_m04_reversible_and_unknown_format(tmp_path):
    creds = [{"user": "a", "stored": "enc:QUJD"}, {"user": "b", "stored": "gAAAAABk123"}, {"user": "c", "stored": "???weird???"}]
    res = run("M04", tmp_path, reference={"M04": {"baseline": {}}}, evidence={"credentials.json": creds})
    assert {"M04.REVERSIBLE_PASSWORD", "M04.UNKNOWN_CREDENTIAL_FORMAT"} <= rules(res)
    code = run("M04", tmp_path / "b", app={"auth.py": "from cryptography.fernet import Fernet\nct = Fernet(k).encrypt(password.encode())\n"}, reference={"M04": {"baseline": {}}})
    assert "M04.REVERSIBLE_PASSWORD" in rules(code)


# --- M05 --------------------------------------------------------------------
def authz(cases, ref=None):
    return dict(reference={"M05": ref or {}}, evidence={"authz-cases.json": envelope("M05", cases)})


def test_m05_purpose_bypass_and_stale_authorization(tmp_path):
    bad = authz([{"case_id": "p", "kind": "purpose_bypass", "status_code": 200, "effects": EFF0},
                 {"case_id": "s", "kind": "stale_authorization", "status_code": 200, "effects": EFF0}])
    res = run("M05", tmp_path / "a", **bad)
    assert {"M05.PURPOSE_BYPASS", "M05.STALE_AUTHORIZATION"} <= rules(res)
    good = authz([{"case_id": "p", "kind": "purpose_bypass", "status_code": 403, "effects": EFF0, "actor":"a","action":"read","resource":"order","positive_id":"pc"},
                  {"case_id": "s", "kind": "stale_authorization", "status_code": 401, "effects": EFF0, "actor":"a","action":"read","resource":"order","positive_id":"pc"},
                  {"case_id":"pc","kind":"positive_control","actor":"b","action":"read","resource":"order","status_code":200,"own_data_returned":True}])
    good["reference"]["M05"]["deny_codes"] = {"read":{"purpose_bypass":403,"stale_authorization":401}}
    assert not {"M05.PURPOSE_BYPASS", "M05.STALE_AUTHORIZATION"} & rules(run("M05", tmp_path / "b", **good))


def test_m05_no_security_declared(tmp_path):
    api = {"openapi": "3.0.0", "info": {"title": "a", "version": "1"}, "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    res = run("M05", tmp_path / "a", app={"api.json": api}, reference={"M05": {}})
    assert "M05.NO_SECURITY_DECLARED" in rules(res, "candidate_requires_review")
    api["security"] = [{"bearer": []}]
    assert "M05.NO_SECURITY_DECLARED" not in rules(run("M05", tmp_path / "b", app={"api.json": api}, reference={"M05": {}}))


def test_m05_defaults_and_age_rule(tmp_path):
    ev = authz([{"case_id": "d", "kind": "defaults", "observations": {"effective": {"public": True}}}], {"privacy_defaults": {"public": False}})
    assert "M05.DEFAULTS_PERMISSIVE" in rules(run("M05", tmp_path / "a", **ev))
    ev = authz([{"case_id": "d", "kind": "defaults", "observations": {"effective": {"public": False}}}], {"privacy_defaults": {"public": False}})
    assert "M05.DEFAULTS_PERMISSIVE" not in rules(run("M05", tmp_path / "b", **ev))
    ev = authz([{"case_id": "x", "kind": "age_boundary", "observations": {"age": 17, "allowed": False}}], {"age_rule": {"min_age": 18}})
    assert "M05.AGE_RULE_VIOLATED" not in rules(run("M05", tmp_path / "c", **ev))
    ev = authz([{"case_id": "x", "kind": "age_boundary", "observations": {"age": 17, "allowed": True}}], {"age_rule": {"min_age": 18}})
    assert "M05.AGE_RULE_VIOLATED" in rules(run("M05", tmp_path / "d", **ev))


# --- M06 --------------------------------------------------------------------
def test_m06_recovery_diff_and_device_backup(tmp_path):
    bad = {"backup-cases.json": envelope("M06", [{"case_id": "l", "kind": "loss_simulation", "observations": {"evidence_preserved": True, "recovery_diff": 3}}])}
    assert "M06.RECOVERY_DIFF" in rules(run("M06", tmp_path / "a", reference={"M06": {}}, evidence=bad))
    ok = {"backup-cases.json": envelope("M06", [{"case_id": "l", "kind": "loss_simulation", "observations": {"evidence_preserved": True, "recovery_diff": 0}}])}
    assert "M06.RECOVERY_DIFF" not in rules(run("M06", tmp_path / "b", reference={"M06": {}}, evidence=ok))
    mf = '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:allowBackup="true"/></manifest>'
    res = run("M06", tmp_path / "c", app={"AndroidManifest.xml": mf}, reference={"M06": {"device_backup_allowed": False}})
    assert "M06.DEVICE_BACKUP_ENABLED" in rules(res)
    nobase = run("M06", tmp_path / "d", app={"AndroidManifest.xml": mf}, reference={"M06": {}})
    assert "M06.DEVICE_BACKUP_ENABLED" in rules(nobase, "insufficient_evidence")  # sin baseline: nunca favorable


# --- M08 --------------------------------------------------------------------
TREAT = {"treatment_id": "T1", "purpose_id": "P", "legal_basis_ref": "LB", "application": "a", "scope": "s", "decision_required": True}


def test_m08_decision_metadata_incomplete(tmp_path):
    dec = {"decision_id": "D", "treatment_id": "T1", "application": "a", "scope": "s", "date": "", "approver": ""}
    res = run("M08", tmp_path, reference={"M08": {"treatments": [TREAT]}}, evidence={"decisions.json": [dec]})
    assert "M08.DECISION_METADATA_INCOMPLETE" in rules(res, "candidate_requires_review")


def consent_ev(cases):
    return {"consent-cases.json": envelope("M08", cases)}


def test_m08_consent_ordering_propagation_history_deferred_notice(tmp_path):
    seq = {"case_id": "q", "kind": "consent_sequence", "observations": {"events": [{"version": 1, "type": "grant"}, {"version": 2, "type": "withdraw"}], "final_state": "granted", "optional_use_allowed": True, "consumer_down": True, "propagation_reported_complete": True}}
    hist = {"case_id": "h", "kind": "consent_history", "observations": {"events": [{"event_id": "1", "subject_ref": "s"}], "editable_by": ["dev"]}}
    job = {"case_id": "j", "kind": "deferred_job", "observations": {"job_continued": True}}
    note = {"case_id": "n", "kind": "notice_link", "observations": {"link_accessible": False, "notice_version": "a", "capture_point_version": "b"}}
    res = run("M08", tmp_path / "a", reference={"M08": {"treatments": [], "consent_history_editors": ["admin"]}}, evidence=consent_ev([seq, hist, job, note]))
    assert {"M08.CONSENT_ORDERING", "M08.CONSENT_PROPAGATION", "M08.CONSENT_EVENT_FIELDS", "M08.DEFERRED_REVALIDATION", "M08.NOTICE_VERSION_MISMATCH"} <= rules(res, "confirmed_technical_failure")
    good_seq = dict(seq, observations={"events": seq["observations"]["events"], "final_state": "withdrawn", "optional_use_allowed": False, "consumer_down": True, "propagation_reported_complete": False})
    good_hist = {"case_id": "h", "kind": "consent_history", "observations": {"events": [{k: "x" for k in ("event_id", "subject_ref", "purpose", "type", "version", "received_at", "notice_version")}], "editable_by": ["admin"]}}
    good = run("M08", tmp_path / "b", reference={"M08": {"treatments": [], "consent_history_editors": ["admin"]}},
               evidence=consent_ev([good_seq, good_hist, {"case_id": "j", "kind": "deferred_job", "observations": {"job_continued": False}},
                                    {"case_id": "n", "kind": "notice_link", "observations": {"link_accessible": True, "notice_version": "a", "capture_point_version": "a"}},
                                    {"case_id": "at", "kind": "atomicity", "observations": {"withdrawal_lost_on_failure": False}}]))
    assert not rules(good, "confirmed_technical_failure")


def test_m08_atomicity_failure(tmp_path):
    res = run("M08", tmp_path, reference={"M08": {"treatments": []}}, evidence=consent_ev([{"case_id": "at", "kind": "atomicity", "observations": {"withdrawal_lost_on_failure": True}}]))
    assert "M08.CONSENT_PROPAGATION" in rules(res)


# --- M09 --------------------------------------------------------------------
def test_m09_deferred_restriction_and_retention_boundary(tmp_path):
    ev = {"erasure-cases.json": envelope("M09", [
        {"case_id": "d", "kind": "deferred_job", "observations": {"forbidden_action_executed": True}},
        {"case_id": "r", "kind": "retention_boundary", "observations": {"evaluated_at": "2026-04-01", "start_event_date": "2026-01-01", "observed_action": "retained"}}])}
    res = run("M09", tmp_path / "a", reference={"M09": {"retention": {"days": 30}, "copy_map": []}}, evidence=ev)
    assert {"M09.DEFERRED_RESTRICTION", "M09.RETENTION_BOUNDARY"} <= rules(res)
    ok = {"erasure-cases.json": envelope("M09", [
        {"case_id": "d", "kind": "deferred_job", "observations": {"forbidden_action_executed": False}},
        {"case_id": "r", "kind": "retention_boundary", "observations": {"evaluated_at": "2026-01-10", "start_event_date": "2026-01-01", "observed_action": "retained"}},
        {"case_id": "r2", "kind": "retention_boundary", "observations": {"evaluated_at": "2026-01-31", "start_event_date": "2026-01-01", "observed_action": "expired"}}])}
    res = run("M09", tmp_path / "b", reference={"M09": {"retention": {"days": 30}}}, evidence=ok)
    assert not rules(res) & {"M09.DEFERRED_RESTRICTION", "M09.RETENTION_BOUNDARY"}


# --- M10 / M11 --------------------------------------------------------------
def test_m10_config_active_after_exit(tmp_path):
    ev = lambda v: {"traffic-cases.json": envelope("M10", [{"case_id": "x", "kind": "provider_exit", "observations": {"old_config_active": v, "credentials_valid": False}}])}
    assert "M10.CONFIG_ACTIVE_AFTER_EXIT" in rules(run("M10", tmp_path / "a", reference={"M10": {"approved": []}}, evidence=ev(True)))
    assert "M10.CONFIG_ACTIVE_AFTER_EXIT" not in rules(run("M10", tmp_path / "b", reference={"M10": {"approved": []}}, evidence=ev(False)))


def test_m11_decrypt_rotation_revoked(tmp_path):
    bad = {"crypto-cases.json": envelope("M11", [
        {"case_id": "k", "kind": "key_rotation", "observations": {"old_data_readable": False, "new_data_readable": True}},
        {"case_id": "d", "kind": "decrypt_permission", "observations": {"unauthorized_decrypt_denied": False}},
        {"case_id": "c", "kind": "credential_revocation", "observations": {"revoked_still_valid": True}}])}
    res = run("M11", tmp_path / "a", app={"a.py": "x=1\n"}, reference={"M11": {}}, evidence=bad)
    assert {"M11.KEY_ROTATION_FAILED", "M11.DECRYPTION_PERMISSION_EXCESSIVE", "M11.REVOKED_CREDENTIAL_VALID"} <= rules(res)
    good = {"crypto-cases.json": envelope("M11", [
        {"case_id": "k", "kind": "key_rotation", "observations": {"old_data_readable": True, "new_data_readable": True}},
        {"case_id": "d", "kind": "decrypt_permission", "observations": {"unauthorized_decrypt_denied": True}},
        {"case_id": "c", "kind": "credential_revocation", "observations": {"revoked_still_valid": False}}])}
    res = run("M11", tmp_path / "b", app={"a.py": "x=1\n"}, reference={"M11": {}}, evidence=good)
    assert not {"M11.KEY_ROTATION_FAILED", "M11.DECRYPTION_PERMISSION_EXCESSIVE", "M11.REVOKED_CREDENTIAL_VALID"} & rules(res)


# --- M12 --------------------------------------------------------------------
def m12cases(*cases):
    return {"m12-cases.json": envelope("M12", list(cases))}


def test_m12_assessment_metadata_and_digest(tmp_path):
    import hashlib
    doc = b"EIPD"
    a = {"assessment_id": "E", "assumption_id": "A", "version": "", "date": "", "approver": "", "scope": "s", "measure_ids": [], "document_path": "eipd.pdf", "document_digest": "sha256:" + "0" * 64}
    res = run("M12", tmp_path / "a", reference={"M12": {"assumptions": [{"assumption_id": "A", "applicability": "required", "scope": "s"}]}}, evidence={"assessments.json": {"assessments": [a]}, "eipd.pdf": doc})
    assert {"M12.ASSESSMENT_METADATA_INCOMPLETE", "M12.DOCUMENT_DIGEST_MISMATCH"} <= rules(res)
    a2 = dict(a, version="1", date="2026-09-01", approver="x", document_digest="sha256:" + hashlib.sha256(doc).hexdigest())
    res = run("M12", tmp_path / "b", reference={"M12": {"assumptions": [{"assumption_id": "A", "applicability": "required", "scope": "s"}]}}, evidence={"assessments.json": {"assessments": [a2]}, "eipd.pdf": doc})
    assert not {"M12.ASSESSMENT_METADATA_INCOMPLETE", "M12.DOCUMENT_DIGEST_MISMATCH"} & rules(res)


def test_m12_incident_human_model_rules(tmp_path):
    bad = m12cases(
        {"case_id": "s", "kind": "incident_signal", "observations": {"signal_id": "1", "correlation_id": "2"}},
        {"case_id": "r", "kind": "incident_record", "observations": {"folio": "F"}},
        {"case_id": "h", "kind": "human_channel", "observations": {"request_received_in_process": False, "third_party_access_denied": False}},
        {"case_id": "m", "kind": "model_version", "observations": {"decision_has_model_version": False}})
    res = run("M12", tmp_path / "a", reference={"M12": {}}, evidence=bad)
    assert {"M12.INCIDENT_SIGNAL_RECEIVED", "M12.INCIDENT_RECORD_INCOMPLETE", "M12.HUMAN_REVIEW_CHANNEL", "M12.MODEL_VERSION_UNTRACEABLE"} <= rules(res)
    good = m12cases(
        {"case_id": "s", "kind": "incident_signal", "observations": {"signal_id": "1", "correlation_id": "1", "folio": "F", "received_at": "t"}},
        {"case_id": "r", "kind": "incident_record", "observations": {"folio": "F", "detection": "d", "versions": [1], "assignment": "a", "sources": ["x"], "facts_separated": True}},
        {"case_id": "h", "kind": "human_channel", "observations": {"request_received_in_process": True, "third_party_access_denied": True}},
        {"case_id": "m", "kind": "model_version", "observations": {"decision_has_model_version": True, "explanation_ref": "e"}})
    res = run("M12", tmp_path / "b", reference={"M12": {}}, evidence=good)
    assert not {"M12.INCIDENT_SIGNAL_RECEIVED", "M12.INCIDENT_RECORD_INCOMPLETE", "M12.HUMAN_REVIEW_CHANNEL", "M12.MODEL_VERSION_UNTRACEABLE"} & rules(res)


def test_m12_incident_free_text_is_candidate_not_failure(tmp_path):
    rec = m12cases({"case_id": "r", "kind": "incident_record", "observations": {"folio": "F", "detection": "d", "versions": [1], "assignment": "a", "sources": ["x"], "facts_separated": False}})
    res = run("M12", tmp_path, reference={"M12": {}}, evidence=rec)
    assert "M12.INCIDENT_RECORD_INCOMPLETE" in rules(res, "candidate_requires_review")


def test_m12_build_rules(tmp_path):
    obs = {"artifact_digest": "sha256:zzz", "tool": "t", "tool_version": None, "scope": "s", "timestamp": "2026-10-20T00:00:00Z", "report_type": "sca", "advisory_db_date": "2026-01-01",
           "findings": [{"id": "CVE-1", "severity": "critical"}]}
    ref = {"M12": {"expected_artifact_digest": "sha256:aaa", "max_advisory_age_days": 7, "blocking_severities": ["critical"]}}
    res = run("M12", tmp_path / "a", reference=ref, evidence=m12cases({"case_id": "b", "kind": "build_report", "observations": obs}))
    assert {"M12.BUILD_ARTIFACT_MISMATCH", "M12.BUILD_TOOL_METADATA_MISSING", "M12.BUILD_ADVISORY_STALE", "M12.BUILD_FINDING_REPORTED"} <= rules(res)
    good = dict(obs, artifact_digest="sha256:aaa", tool_version="1", advisory_db_date="2026-10-19", findings=[])
    res = run("M12", tmp_path / "b", reference=ref, evidence=m12cases({"case_id": "b", "kind": "build_report", "observations": good}))
    assert not {"M12.BUILD_ARTIFACT_MISMATCH", "M12.BUILD_TOOL_METADATA_MISSING", "M12.BUILD_ADVISORY_STALE", "M12.BUILD_FINDING_REPORTED"} & rules(res)


def test_m05_age_rule_sensitive_guardian_below(tmp_path):
    rule = {"age_rule": {"min_age": 14, "sensitive_guardian_below": 16}}

    def case(obs):
        return authz([{"case_id": "g", "kind": "age_boundary", "observations": obs}], rule)
    # defectuoso: 15 años, dato sensible, sin consentimiento de representante pero se permite
    bad = case({"age": 15, "allowed": True, "data_sensitive": True, "guardian_consent": False})
    assert "M05.AGE_RULE_VIOLATED" in rules(run("M05", tmp_path / "a", **bad))
    # correcto: se deniega sin consentimiento, se permite con consentimiento
    ok1 = case({"age": 15, "allowed": False, "data_sensitive": True, "guardian_consent": False})
    ok2 = case({"age": 15, "allowed": True, "data_sensitive": True, "guardian_consent": True})
    assert "M05.AGE_RULE_VIOLATED" not in rules(run("M05", tmp_path / "b", **ok1))
    assert "M05.AGE_RULE_VIOLATED" not in rules(run("M05", tmp_path / "c", **ok2))
    # sin dato sensible no aplica el umbral adicional
    ok3 = case({"age": 15, "allowed": True, "data_sensitive": False})
    assert "M05.AGE_RULE_VIOLATED" not in rules(run("M05", tmp_path / "d", **ok3))


def test_m07_deadline_rule_extension(tmp_path):
    ref = {"M07": {"sources": ["db"], "deadline_rule": {"amount": 30, "unit": "calendar_days", "holidays": [],
                                                      "extension": {"amount": 30, "unit": "calendar_days"}}}}

    def case(obs):
        return dict(reference=ref, evidence={"rights-cases.json": envelope("M07", [{"case_id": "d", "kind": "deadline", "observations": obs}])})
    # 2026-12-01 + 30 = 2026-12-31; con prórroga +30 = 2027-01-30
    ok = case({"received_at": "2026-12-01", "extended": True, "computed_due": "2027-01-30"})
    assert "M07.DEADLINE_CRITERION_FAILED" not in rules(run("M07", tmp_path / "a", **ok))
    bad = case({"received_at": "2026-12-01", "extended": True, "computed_due": "2026-12-31"})
    assert "M07.DEADLINE_CRITERION_FAILED" in rules(run("M07", tmp_path / "b", **bad))
    ok2 = case({"received_at": "2026-12-01", "computed_due": "2026-12-31"})
    assert "M07.DEADLINE_CRITERION_FAILED" not in rules(run("M07", tmp_path / "c", **ok2))
    # prórroga aplicada sin regla de prórroga => revisión, no pass
    noext = dict(reference={"M07": {"sources": ["db"], "deadline_rule": {"amount": 30, "unit": "calendar_days"}}},
                 evidence={"rights-cases.json": envelope("M07", [{"case_id": "d", "kind": "deadline", "observations": {"received_at": "2026-12-01", "extended": True, "computed_due": "2027-01-30"}}])})
    assert "M07.DEADLINE_CRITERION_FAILED" in rules(run("M07", tmp_path / "d", **noext), "candidate_requires_review")


def test_m05_static_security_declared_records_pass_and_missing_is_flagged(tmp_path):
    spec = {"openapi": "3.0.0", "info": {"title": "a", "version": "1"}, "security": [{"bearer": []}],
            "paths": {"/x": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    ok = make_target(tmp_path / "a", app={"api.json": spec}, reference={"M05": {}})
    res, cases, _ = run_check(ok[0], ok[1], "M05", CAT)
    st = [c for c in cases if c.rule_id == "M05.NO_SECURITY_DECLARED"]
    assert [c.status.value for c in st] == ["passed"] and "no prueba que se aplique" in st[0].observed
    bad = dict(spec); bad.pop("security")
    p, r = make_target(tmp_path / "b", app={"api.json": bad}, reference={"M05": {}})
    _, cases, _ = run_check(p, r, "M05", CAT)
    assert [c.status.value for c in cases if c.rule_id == "M05.NO_SECURITY_DECLARED"] == ["review_required"]


def test_missing_evidence_set_id_is_declared_in_limitations(tmp_path):
    p, r = make_target(tmp_path, reference={"M07": {}})
    r = r.model_copy(update={"evidence_set_id": None})
    res, _, _ = run_check(p, r, "M07", CAT)
    assert any("evidence_set_id" in x for x in res.limitations)
