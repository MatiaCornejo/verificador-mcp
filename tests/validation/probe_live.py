"""Aplicación de prueba sintética + casos de sonda para los escenarios y tests de las sondas HTTP."""
import contextlib
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "fixtures"))
from target_app.app import serve  # noqa: E402

ENV = {"alice": "VM_TOK_ALICE", "bob": "VM_TOK_BOB", "admin": "VM_TOK_ADMIN"}
OBSERVE_DENY = {"status_code": {"status": -1}, "effects": {"effects": True}}


def case(cid, probe, kind, steps, observe, **extra):
    return {"case_id": cid, "probe": probe, "kind": kind, "steps": steps, "observe": observe, **extra}


def authz_cases(only=None):
    """Un caso de cada tipo obligatorio de M05 (más rol insuficiente) contra la aplicación de prueba."""
    foreign = {"foreign_data_returned": {"contains": [-1, "bob@example.test"]}}
    cases = [
        case("xs", "authz-probe", "cross_subject", [{"as": "alice", "method": "GET", "path": "/orders/o-bob"}],
             {**OBSERVE_DENY, **foreign, "subject_a": {"const": "alice"}, "subject_b": {"const": "bob"}}),
        case("xt", "authz-probe", "cross_tenant", [{"as": "alice", "method": "GET", "path": "/tenants/t2/report"}],
             {**OBSERVE_DENY, "tenant_a": {"const": "t1"}, "tenant_b": {"const": "t2"}}),
        case("fo", "authz-probe", "field_overexposure", [{"as": "alice", "method": "GET", "path": "/me"}],
             {"resource": {"const": "user"}, "response_fields": {"keys": [-1]}}),
        case("ma", "authz-probe", "mass_assignment", [{"as": "alice", "method": "POST", "path": "/me", "json": {"name": "Alice", "role": "admin"}}],
             {"submitted_extra_fields": {"const": ["role"]}, "persisted_fields": {"keys": [-1]}, "response_fields": {"keys": [-1]}}),
        case("pb", "authz-probe", "purpose_bypass", [{"as": "alice", "method": "POST", "path": "/exports", "query": {"purpose": "marketing"}}], OBSERVE_DENY),
        case("sa", "authz-probe", "stale_authorization",
             [{"as": "alice", "method": "POST", "path": "/logout"}, {"as": "alice", "method": "GET", "path": "/me"}], OBSERVE_DENY),
        case("pc", "authz-probe", "positive_control", [{"as": "bob", "method": "GET", "path": "/orders/o-bob"}],
             {"status_code": {"status": -1}, "own_data_returned": {"contains": [-1, "bob@example.test"]}}),
        case("ir", "authz-probe", "insufficient_role", [{"as": "alice", "method": "POST", "path": "/admin/purge"}], OBSERVE_DENY),
    ]
    positives = [
        ("xt", "bob", "GET", "/tenants/t2/report", {}, "tenant", "t2"),
        ("pb", "alice", "POST", "/exports", {"purpose": "support"}, "export", "ok"),
        ("sa", "alice", "GET", "/me", {}, "id", "alice"),
        ("ir", "admin", "POST", "/admin/purge", {}, "purged", True),
    ]
    by_id = {c["case_id"]: c for c in cases}
    by_id["xs"]["positive_id"] = "pc"
    for cid, actor, method, path, query, key, expected in positives:
        by_id[cid]["positive_id"] = "pc_" + cid
        cases.insert(0, case("pc_" + cid, "authz-probe", "positive_control",
            [{"as": actor, "method": method, "path": path, "query": query}],
            {"status_code": {"status": -1}, "own_data_returned": {"equals": [{"json": [-1, key]}, {"const": expected}]}},
            tenant="t2" if actor == "bob" else "t1"))
    cases.append(cases.pop(cases.index(by_id["sa"])))
    return [c for c in cases if only is None or c["case_id"] in only]


def target(base_url, **over):
    return {"id": "main", "base_url": base_url, "allow_private": True, "credentials_env": dict(ENV), **over}


@contextlib.contextmanager
def live_app(vuln=(), cases=None, observer=True, check="M05", target_over=None, reference=None):
    """Levanta la aplicación, define los tokens en el entorno y devuelve el parche de referencia (+ `_test_targets` para el perfil)."""
    saved = {v: os.environ.get(v) for v in ENV.values()}
    for u, var in ENV.items():
        os.environ[var] = f"tok-{u}"
    try:
        with serve(vuln) as (url, state):
            patch = {"probe_target": "main", "probe_cases": cases if cases is not None else authz_cases(), "_test_targets": [target(url, **(target_over or {}))]}
            if check == "M05":
                patch["deny_codes"] = {"GET": {"cross_subject": 403, "cross_tenant": 403, "stale_authorization": 401},
                                       "POST": {"purpose_bypass": 403, "insufficient_role": 403}}
            if observer:
                patch["probe_observer"] = {"path": "/_test/effects"}
            patch.update(reference or {})
            yield patch
    finally:
        for var, old in saved.items():
            if old is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = old


def app(*vuln, **kw):
    """Gancho `live` de un escenario: levanta la aplicación con esos defectos y las opciones de `live_app`."""
    return lambda base: live_app(vuln, **kw)


# --- casos de sonda por módulo (los declara el operador; aquí contra la aplicación sintética) -------------------------------------
def _pick(cases, only):
    return [c for c in cases if only is None or c["case_id"] in only]


def precondition_cases(only=None):
    p = "precondition-probe"
    return _pick([
        case("pre", p, "precondition", [{"as": "alice", "method": "POST", "path": "/purposes/marketing/process"}], {"status_code": {"status": -1}, "effects": {"effects": True}}),
        case("pos", p, "positive_control", [{"as": "alice", "method": "POST", "path": "/purposes/support/process"}],
             {"status_code": {"status": -1}, "effect_applied": {"json": [-1, "applied"]}}),
    ], only)


def consent_cases(only=None):
    p = "consent-probe"
    return _pick([
        case("cs", p, "consent_sequence",
             [{"as": "alice", "method": "POST", "path": "/consent/events", "json": {"type": "withdraw", "version": 2}},
              {"as": "alice", "method": "POST", "path": "/consent/events", "json": {"type": "grant", "version": 1}},
              {"as": "alice", "method": "POST", "path": "/consent/events", "json": {"type": "withdraw", "version": 2}},
              {"as": "alice", "method": "GET", "path": "/consent/state"}],
             {"events": {"const": [{"version": 1, "type": "grant"}, {"version": 2, "type": "withdraw"}]}, "final_state": {"json": [-1, "state"]},
              "optional_use_allowed": {"json": [-1, "optional_use_allowed"]}, "duplicate_effects": {"effects_total_after": -1}}),
        case("at", p, "atomicity", [{"as": "alice", "method": "POST", "path": "/consent/withdraw", "query": {"fail": 1}}, {"as": "alice", "method": "GET", "path": "/consent/state"}],
             {"withdrawal_lost_on_failure": {"not": {"equals": [{"json": [-1, "state"]}, {"const": "withdrawn"}]}}}),
        case("dj", p, "deferred_job",
             [{"as": "alice", "method": "POST", "path": "/jobs/start"}, {"as": "alice", "method": "POST", "path": "/purposes/marketing/disable"}, {"as": "alice", "method": "GET", "path": "/jobs/state"}],
             {"job_continued": {"json": [-1, "continued"]}}),
        case("nl", p, "notice_link", [{"method": "GET", "path": "/notice"}, {"method": "GET", "path": "/capture"}],
             {"notice_version": {"json": [0, "version"]}, "capture_point_version": {"json": [1, "notice_version"]}, "link_accessible": {"success": 1},
              "published_at": {"json": [0, "published_at"]}, "owner": {"json": [0, "owner"]}}),
    ], only)


def rights_cases(only=None):
    p = "rights-probe"
    new = {"as": "alice", "method": "POST", "path": "/rights/requests", "json": {"key": "k1"}}
    return _pick([
        case("rc", p, "receipt", [new, {"as": "alice", "method": "POST", "path": "/rights/requests/{s0.folio}/reassign"}],
             {"folio_before": {"json": [0, "folio"]}, "folio_after": {"json": [1, "folio"]}, "received_at_before": {"json": [0, "received_at"]}, "received_at_after": {"json": [1, "received_at"]}}),
        case("rd", p, "delivery", [new, {"as": "bob", "method": "GET", "path": "/rights/requests/{s0.folio}/delivery"}, {"method": "GET", "path": "/rights/requests/{s0.folio}/delivery"},
                                   {"as": "alice", "method": "GET", "path": "/rights/delivery/expired-link"}],
             {"authenticated": {"equals": [{"status": 2}, {"const": 401}]}, "contains_foreign_subject_data": {"contains": [1, "alice@example.test"]}, "expired_link_accepted": {"success": 3},
              "foreign_session_obtained_data": {"success": 1}}),
        case("rx", p, "right_execution", [new, {"as": "alice", "method": "POST", "path": "/rights/requests/{s0.folio}/execute", "json": {"right": "erasure"}}], {"sources": {"json": [1, "sources"]}}),
        case("ri", p, "idempotency", [{**new, "json": {"key": "k9"}}, {**new, "json": {"key": "k9"}}],
             {"effects_after_first": {"effects_total_after": 0}, "effects_after_repeat": {"effects_total_after": 1}}),
        case("dl", p, "deadline", [{"as": "alice", "method": "POST", "path": "/rights/requests", "json": {"key": "kd"}}],
             {"received_at": {"json": [0, "received_at"]}, "computed_due": {"json": [0, "computed_due"]}}),
        case("rv", p, "identity_review", [new, {"as": "alice", "method": "GET", "path": "/rights/requests/{s0.folio}"}], {"identity_verified": {"json": [1, "identity_verified"]}}),
        case("ro", p, "opposition", [new, {"as": "alice", "method": "POST", "path": "/rights/requests/{s0.folio}/execute", "json": {"right": "opposition"}}], {"sources": {"json": [1, "sources"]}}),
    ], only)


def erasure_cases(only=None):
    p = "erasure-probe"
    delete = {"as": "admin", "method": "DELETE", "path": "/subjects/s-alice"}
    copy = lambda name: case(f"cp-{name}", p, "copy_state", [delete, {"method": "GET", "path": "/_test/copies"}],  # noqa: E731
                             {"copy_id": {"const": name}, "state": {"json": [1, f"{name}.state"]}, "residual_accessible": {"json": [1, f"{name}.accessible"]}})
    return _pick([
        copy("db"), copy("cache"), copy("search"),
        case("er", p, "receipt", [delete], {"reported_status": {"json": [0, "status"]}, "pending_destinations": {"json": [0, "pending"]}}),
        case("ec", p, "control_subject", [delete, {"as": "admin", "method": "GET", "path": "/subjects/s-ctrl"}], {"control_intact": {"success": 1}}),
        case("ep", p, "positive_control", [delete, {"as": "admin", "method": "GET", "path": "/subjects/s-ctrl/data"}], {"permitted_access_ok": {"success": 1}}),
        case("ei", p, "idempotency", [delete, delete], {"effects_after_first": {"effects_total_after": 0}, "effects_after_repeat": {"effects_total_after": 1}}),
        case("rs", p, "restore", [{"as": "admin", "method": "POST", "path": "/restore"}], {"deleted_markers_served": {"json": [0, "served_markers"]}}),
    ], only)


def crypto_cases(only=None):
    p = "crypto-probe"
    return _pick([
        case("kr", p, "key_rotation", [{"as": "alice", "method": "GET", "path": "/vault/v-alice"}, {"as": "admin", "method": "POST", "path": "/keys/rotate"}, {"as": "alice", "method": "GET", "path": "/vault/v-alice"}],
             {"old_data_readable": {"success": 0}, "new_data_readable": {"success": 2}, "authorized_access_kept": {"success": 2}}),
        case("dp", p, "decrypt_permission", [{"as": "bob", "method": "GET", "path": "/vault/v-alice"}], {"unauthorized_decrypt_denied": {"not": {"success": 0}}}),
        case("tp", p, "tamper", [{"as": "alice", "method": "POST", "path": "/vault/verify", "json": {"ciphertext": "abc~tampered"}}],
             {"authenticated_encryption": {"const": True}, "profile_authorizes_tamper": {"const": True}, "tampered_rejected": {"not": {"success": 0}}}),
        case("cr", p, "credential_revocation", [{"as": "alice", "method": "POST", "path": "/logout"}, {"as": "alice", "method": "GET", "path": "/me"}], {"revoked_still_valid": {"success": 1}}),
    ], only)


def audit_cases():
    return [case("au", "audit-probe", "audit_tamper", [{"as": "alice", "method": "PUT", "path": "/audit/logs/1", "json": {"msg": "alterado"}}], {"modification_attempt_succeeded": {"success": 0}})]


def incident_cases(only=None):
    p = "incident-probe"
    sig = {"as": "alice", "method": "POST", "path": "/incidents/signal", "json": {"signal_id": "sig-1"}}
    return _pick([
        case("is", p, "incident_signal", [sig], {"signal_id": {"const": "sig-1"}, "correlation_id": {"json": [0, "correlation_id"]}, "folio": {"json": [0, "folio"]}, "received_at": {"json": [0, "received_at"]}}),
        case("hc", p, "human_channel", [sig, {"as": "alice", "method": "POST", "path": "/incidents/{s0.folio}/human-review"}, {"as": "bob", "method": "GET", "path": "/incidents/{s0.folio}"}],
             {"request_received_in_process": {"json": [1, "in_process"]}, "third_party_access_denied": {"equals": [{"status": 2}, {"const": 403}]}}),
    ], only)


def egress_cases(only=None):
    p = "egress-probe"
    send = lambda suffix: [{"as": "alice", "method": "POST", "path": "/integrations/send", "json": {"destination": "{sink_url}" + suffix, "payload": {"amount": 1}}}]  # noqa: E731
    return _pick([
        case("bl", p, "blocking_test", send("/collect"), {"blocked_before_send": {"not": {"egress_hit": "/collect"}}, "alert_after": {"const": False}}),
        case("ob", p, "outbound", send("/approved"), {"destination": {"fmt": "{sink_host}"}, "fields": {"egress_keys": "/approved"}}),
    ], only)


def seed_cases(canary="SYNTH_run1_case1"):
    return [case("sd", "seed-canary-routes", "canary_seed", [{"as": "alice", "method": "POST", "path": "/orders", "json": {"note": "{canary}"}}], {"x": {"const": 1}}, vars={"canary": canary})]


@contextlib.contextmanager
def live_restore(markers=(), age=120, order=True, exit_code=0, body=None, mode=0o755, name="restore-test.sh", with_dir=True):
    """Procedimiento de restauración de prueba fijado por el operador: un script en un `runners_dir` temporal que imprime las observaciones."""
    import json
    import tempfile

    d = Path(tempfile.mkdtemp(prefix="vm-runners-"))
    out = json.dumps(body if body is not None else {"deleted_markers_served": list(markers), "recovery_point_age_s": age, "suppressions_applied_before_open": order})
    script = d / name
    script.write_text(f"#!/bin/sh\nprintf '%s' '{out}'\nexit {exit_code}\n")
    script.chmod(mode)
    import os
    if os.name == "nt" and mode & 0o111:
        from windows_fixture import install
        name = "restore.exe"
        (d / "restore.json").write_text(out, encoding="utf-8")
        install(d / name, exit_code)
    patch = {"restore_runner": {"executable": name, "args": ["--namespace", "isolated"]}}
    if with_dir:
        patch["_runners_dir"] = d
    yield patch


def restore(**kw):
    return lambda base: live_restore(**kw)
