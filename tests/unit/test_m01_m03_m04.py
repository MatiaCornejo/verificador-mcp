import hashlib
import json
from pathlib import Path

from helpers import envelope, make_target, write
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import TechnicalResult as R
from verificador_mcp.runner import run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "api", "version": "1"},
    "paths": {"/users": {"post": {
        "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}},
        "responses": {"201": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}},
    }}},
    "components": {"schemas": {"User": {"type": "object", "properties": {"email": {"type": "string"}, "name": {"type": "string"}}}}},
}


def inv(field, direction, **kw):
    d = {"component": "openapi", "operation": "POST /users", "direction": direction, "field_path": field,
         "type": "string", "classification": "personal", "purpose": "P1", "owner": "team"}
    d.update(kw)
    return d


FULL_INV = [inv(f, d) for f in ("email", "name") for d in ("in", "out")]
DEST = [{"destination_key": "api.stripe.com", "purpose": "pagos", "owner": "team"}]


def m01(tmp, openapi=OPENAPI, inventory=FULL_INV, code=None, dests=DEST):
    app = {"openapi.json": openapi}
    app.update(code or {"src/pay.py": "import requests\nrequests.post('https://api.stripe.com/v1/charges')\n"})
    return make_target(tmp, app=app, reference={"M01": {"inventory": inventory, "destinations": dests}})


def test_m01_identical_inventory_passes_T03(tmp_path):
    p, r = m01(tmp_path)
    res, cases, _ = run_check(p, r, "M01", CAT)
    assert res.technical_result is R.pass_, [c.model_dump() for c in cases if c.status.value != "passed"]
    assert res.coverage.failed == 0 and res.coverage.review_required == 0


def test_m01_new_field_is_candidate_with_locator_T03(tmp_path):
    ap = json.loads(json.dumps(OPENAPI))
    ap["components"]["schemas"]["User"]["properties"]["birthdate"] = {"type": "string"}
    p, r = m01(tmp_path, openapi=ap)
    res, cases, _ = run_check(p, r, "M01", CAT)
    assert res.technical_result is R.review_required
    f = [x for x in res.findings if x.rule_id == "M01.UNCLASSIFIED_FIELD"]
    assert f and "birthdate" in f[0].observed and "openapi.json#/paths" in f[0].observed
    assert "personal" not in f[0].observed  # no clasifica jurídicamente


def test_m01_new_destination_and_sdk(tmp_path):
    code = {"src/a.py": "import sentry_sdk\nx='https://tracker.evil.io/p'\n"}
    p, r = m01(tmp_path, code=code)
    res, _, _ = run_check(p, r, "M01", CAT)
    obs = " ".join(f.observed for f in res.findings)
    assert "tracker.evil.io" in obs and "sdk:sentry" in obs
    assert res.technical_result is R.review_required


def test_m01_missing_purpose_and_owner_fail(tmp_path):
    bad = [inv("email", "in", purpose=""), inv("name", "in", owner=""), inv("email", "out"), inv("name", "out")]
    p, r = m01(tmp_path, inventory=bad)
    res, _, _ = run_check(p, r, "M01", CAT)
    assert res.technical_result is R.fail
    assert {f.rule_id for f in res.findings} >= {"M01.MISSING_PURPOSE", "M01.MISSING_OWNER"}


def test_m01_empty_inputs_never_pass(tmp_path):
    p, r = make_target(tmp_path, app={"README.md": "nada"}, reference={"M01": {}})
    res, _, _ = run_check(p, r, "M01", CAT)
    assert res.technical_result is R.inconclusive


def test_m01_android_permission(tmp_path):
    manifest = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                '<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/><application/></manifest>')
    p, r = m01(tmp_path, code={"android/AndroidManifest.xml": manifest})
    res, _, _ = run_check(p, r, "M01", CAT)
    assert any(f.rule_id == "M01.UNREGISTERED_PERMISSION" for f in res.findings)
    assert any("no hay conector de dispositivo" in x for x in res.limitations)


# --- M03 -----------------------------------------------------------------

def m03(tmp, prov, data):
    ev = {"provenance.json": prov}
    ev.update({k: v for k, v in data.items()})
    datasets = [{"dataset_id": k, "path": f"{k}.csv"} for k in [d for d in data]]
    ev = {"provenance.json": prov}
    ds = []
    for name, content in data.items():
        ev[f"{name}.csv"] = content
        ds.append({"dataset_id": name, "path": f"{name}.csv"})
    return make_target(tmp, reference={"M03": {"datasets": ds, "required_safeguards": ["encrypted", "retention_limit"]}}, evidence=ev)


def sha(t):
    return "sha256:" + hashlib.sha256(t.encode()).hexdigest()


def test_m03_synthetic_ok_T05(tmp_path):
    t = "id,email\n1,a@example.com\n"
    p, r = m03(tmp_path, [{"dataset_id": "syn", "sha256": sha(t), "provenance": "synthetic"}], {"syn": t})
    res, _, _ = run_check(p, r, "M03", CAT)
    assert res.technical_result is R.pass_


def test_m03_unknown_provenance_review_T05(tmp_path):
    t = "x\n"
    p, r = m03(tmp_path, [{"dataset_id": "d", "sha256": sha(t), "provenance": "unknown"}], {"d": t})
    res, _, _ = run_check(p, r, "M03", CAT)
    assert res.technical_result is R.review_required


def test_m03_production_copy_without_decision_fails_T05(tmp_path):
    t = "id,email\n1,juan@gmail.com\n"
    p, r = m03(tmp_path, [{"dataset_id": "prod", "sha256": sha(t), "provenance": "production_copy"}], {"prod": t})
    res, _, _ = run_check(p, r, "M03", CAT)
    assert res.technical_result is R.fail
    assert any(f.rule_id == "M03.PRODUCTION_COPY_UNAUTHORIZED" for f in res.findings)


def test_m03_pseudonym_presented_as_anonymous_T05(tmp_path):
    t = "id\nabc123\n"
    prov = [{"dataset_id": "a", "sha256": sha(t), "provenance": "synthetic", "claimed_anonymous": True, "transformations": ["sha256"]}]
    p, r = m03(tmp_path, prov, {"a": t})
    res, _, _ = run_check(p, r, "M03", CAT)
    assert res.technical_result is R.fail
    assert any(f.rule_id == "M03.PSEUDONYM_AS_ANONYMOUS" for f in res.findings)


def test_m03_hash_mismatch_and_real_rut(tmp_path):
    t = "rut\n12.345.678-5\n"
    p, r = m03(tmp_path, [{"dataset_id": "s", "sha256": "sha256:" + "0" * 64, "provenance": "synthetic"}], {"s": t})
    res, _, _ = run_check(p, r, "M03", CAT)
    rules = {f.rule_id for f in res.findings}
    assert "M03.MANIFEST_HASH_MISMATCH" in rules and "M03.IDENTIFIERS_IN_SYNTHETIC" in rules
    assert "12.345.678-5" not in json.dumps([f.model_dump() for f in res.findings])


# --- M04 -----------------------------------------------------------------

BASE = {"argon2": {"m_min": 19456, "t_min": 2, "p_min": 1}, "bcrypt": {"cost_min": 10}}
ARGON_OK = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNo"


def m04(tmp, creds=None, code=None, baseline=BASE):
    ev = {"credentials.json": creds} if creds is not None else {}
    return make_target(tmp, app=code or {}, evidence=ev,
                       reference={"M04": {"baseline": baseline, "synthetic_passwords": {"alice": "S1nt!pw", "bob": "S1nt!pw"}}})


def test_m04_kdf_ok_T06(tmp_path):
    creds = [{"user": "alice", "stored": ARGON_OK}, {"user": "bob", "stored": ARGON_OK.replace("c29tZXNhbHQ", "b3RoZXJzYWx0")}]
    p, r = m04(tmp_path, creds)
    res, _, _ = run_check(p, r, "M04", CAT)
    assert res.technical_result is R.pass_, res.findings


def test_m04_plaintext_fast_hash_and_params_T06(tmp_path):
    creds = [
        {"user": "alice", "stored": "S1nt!pw"},
        {"user": "carol", "stored": "5f4dcc3b5aa765d61d8327deb882cf99"},
        {"user": "dave", "stored": "$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$aGFzaA"},
    ]
    p, r = m04(tmp_path, creds)
    res, _, _ = run_check(p, r, "M04", CAT)
    assert res.technical_result is R.fail
    assert {"M04.PLAINTEXT_PASSWORD", "M04.FAST_HASH", "M04.PARAMETERS_BELOW_BASELINE"} <= {f.rule_id for f in res.findings}


def test_m04_no_baseline_is_inconclusive_not_pass(tmp_path):
    creds = [{"user": "alice", "stored": ARGON_OK}]
    p, r = m04(tmp_path, creds, baseline={})
    res, _, _ = run_check(p, r, "M04", CAT)
    assert res.technical_result is not R.pass_


def test_m04_code_fast_hash_and_low_bcrypt(tmp_path):
    code = {"auth.py": "import hashlib, bcrypt\nh = hashlib.sha256(password.encode()).hexdigest()\nb = bcrypt.hashpw(pw, bcrypt.gensalt(rounds=4))\n"}
    p, r = m04(tmp_path, code=code)
    res, _, _ = run_check(p, r, "M04", CAT)
    rules = {f.rule_id for f in res.findings}
    assert "M04.FAST_HASH" in rules and "M04.PARAMETERS_BELOW_BASELINE" in rules


def test_m04_salt_reuse(tmp_path):
    creds = [{"user": "alice", "stored": ARGON_OK, "group": "g"}, {"user": "bob", "stored": ARGON_OK, "group": "g"}]
    p, r = m04(tmp_path, creds)
    res, _, _ = run_check(p, r, "M04", CAT)
    assert any(f.rule_id == "M04.SALT_REUSE" for f in res.findings)


def test_report_written_with_ids_and_hashes(tmp_path):
    creds = [{"user": "alice", "stored": ARGON_OK}]
    p, r = m04(tmp_path, creds)
    res, _, _ = run_check(p, r, "M04", CAT)
    out = p.reports_root / res.report_id
    for f in ("context.json", "cases.json", "result.json", "evidence-manifest.json", "report.md"):
        assert (out / f).is_file()
    assert res.input_digest.startswith("sha256:")
    assert "hunter" not in (out / "report.md").read_text()


def test_m01_non_dict_properties_in_unrelated_json_does_not_crash(tmp_path):
    """Un JSON ajeno con "properties": true no es un esquema y no debe tumbar el check."""
    p, r = m01(tmp_path, code={"src/pay.py": "import requests\nrequests.post('https://api.stripe.com/v1/charges')\n",
                               "notes/.editor/core-plugins.json": {"properties": True}})
    res, cases, _ = run_check(p, r, "M01", CAT)
    assert not any("error interno" in x for x in res.limitations)
    assert res.technical_result is R.pass_
