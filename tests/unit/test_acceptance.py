"""Pruebas de aceptación T19, T20 e Y02/Y03/Y05/Y09/Y10 (SPEC §25, §32, §38)."""
import hashlib
import re
from pathlib import Path

from helpers import REV, envelope, make_target
from verificador_mcp.card import run_card
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import CardRequest, TechnicalResult as R
from verificador_mcp.point_eval import EVALUATORS
from verificador_mcp.manifest import build_manifest
from verificador_mcp.point_map import point_rules
from verificador_mcp.registry import TOOL_BY_CHECK, implemented_checks
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
ARGON = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNo"
REF = {"M04": {"baseline": {"argon2": {"m_min": 19456, "t_min": 2, "p_min": 1}}}}


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(root)).encode() + p.read_bytes())
    return h.hexdigest()


def test_T19_swapping_good_fixture_for_defective_changes_result(tmp_path):
    good = [{"user": "a", "stored": ARGON}]
    bad = [{"user": "a", "stored": "5f4dcc3b5aa765d61d8327deb882cf99"}]
    p, r = make_target(tmp_path / "g", reference=REF, evidence={"credentials.json": good})
    p2, r2 = make_target(tmp_path / "b", reference=REF, evidence={"credentials.json": bad})
    assert run_check(p, r, "M04", CAT)[0].technical_result is R.pass_
    assert run_check(p2, r2, "M04", CAT)[0].technical_result is R.fail


def test_T20_no_business_flows_no_writes_outside_reports_no_unsafe_calls(tmp_path):
    names = set(TOOL_BY_CHECK.values()) | {"validate_priority_card", "validate_control_traceability", "list_validation_capabilities"}
    assert not [n for n in names if re.search(r"consent|erase|approve|authorize|notify|deploy|release", n)]
    p, r = make_target(tmp_path, app={"auth.py": "password = 1\n"}, reference=REF, evidence={"credentials.json": [{"user": "a", "stored": ARGON}]})
    app_before, ev_before, ref_before = tree_hash(p.repository_root), tree_hash(p.evidence_input_root), tree_hash(p.reference_root)
    run_check(p, r, "M04", CAT)
    assert (tree_hash(p.repository_root), tree_hash(p.evidence_input_root), tree_hash(p.reference_root)) == (app_before, ev_before, ref_before)
    src = "".join(f.read_text() for f in (ROOT / "src").rglob("*.py"))
    assert "shell=True" not in src and "verify=False" not in src and "os.system" not in src
    assert "requests" not in src and "urllib.request" not in src and "smtplib" not in src


def test_Y02_four_platform_profiles_have_detector_tests(tmp_path):
    and_mf = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.CAMERA"/>'
              '<application android:allowBackup="true" android:usesCleartextTraffic="true" android:debuggable="true"/></manifest>')
    plist = (b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>NSAppTransportSecurity</key><dict>'
             b'<key>NSAllowsArbitraryLoads</key><true/></dict><key>NSLocationWhenInUseUsageDescription</key><string>x</string></dict></plist>')
    electron = "new BrowserWindow({webPreferences:{nodeIntegration: true, webSecurity: false}})\n"
    app = {"android/AndroidManifest.xml": and_mf, "ios/Info.plist": plist, "desktop/main.js": electron, "web/api.json": {"openapi": "3.0.0", "info": {"title": "a", "version": "1"}, "paths": {}}}
    ref = {"M01": {"allowed_permissions": []}, "M06": {"device_backup_allowed": False}, "M11": {"tls_baseline": {"min_version": "TLSv1.2"}}}
    p, r = make_target(tmp_path, app=app, reference=ref, platforms=("web", "api", "mobile", "desktop"))
    m01 = run_check(p, r, "M01", CAT)[0]
    m06 = run_check(p, r, "M06", CAT)[0]
    m11 = run_check(p, r, "M11", CAT)[0]
    assert any("android.permission.CAMERA" in f.observed for f in m01.findings)           # MOB03
    assert any("allowBackup" in f.observed for f in m06.findings)                         # MOB07
    obs = " ".join(f.observed for f in m11.findings)
    for needle in ("usesCleartextTraffic", "NSAllowsArbitraryLoads", "nodeIntegration=true", "webSecurity=false", "debuggable"):  # MOB11/DSK07
        assert needle in obs, needle
    assert any("no hay conector de dispositivo" in x for x in m11.limitations)           # límite explícito


def test_Y03_every_surface_links_checks_evidence_refs_and_locator():
    impl = implemented_checks()
    n = 0
    for plat in CAT.raw["platform_profiles"]:
        for s in plat["surfaces"]:
            n += 1
            assert s["check_ids"] and set(s["check_ids"]) <= set(impl)
            assert s["project_standard_reference"] and s["source_locator"] and s["required_acceptance"]
    assert n == 40


def test_Y05_manifest_refuses_to_declare_complete_with_missing_probes():
    m = build_manifest(CAT, ROOT / "tests")
    assert m["complete_delivery"] is False
    assert "mobile/desktop sin conector" in m["complete_delivery_reason"] and "agent_proposed" in m["complete_delivery_reason"]
    assert "tls-handshake" in m["implemented_probes"] and m["complete_delivery"] is False
    assert m["summary"]["checks_implemented"] == 12 and m["summary"]["points_total"] == 112


def test_Y09_all_112_points_keep_assertions_and_human_residual_on_four_profiles():
    for pid, p in CAT.points.items():
        assert set(p["platform_profiles"]) == {"web", "api", "mobile", "desktop"}, pid
        assert p["technical_predicate"] and p["human_residual"] and p["evidence_required"], pid
        assert point_rules(pid)[1], pid


def test_Y10_result_keeps_obligation_to_evidence_chain(tmp_path):
    ev = {"consent-cases.json": envelope("M08", [{"case_id": "c", "kind": "consent_sequence", "observations": {
        "events": [{"version": 1, "type": "grant"}, {"version": 2, "type": "withdraw"}], "final_state": "withdrawn", "optional_use_allowed": False}}])}
    p, r = make_target(tmp_path, reference={"M08": {}}, evidence=ev)
    res, _ = run_card(p, CardRequest(**{**r.model_dump(), "card_id": "F02", "point_ids": ["F02.P02"]}), CAT)
    t = res.traceability[0]
    assert t["obligation_refs"] and t["check_ids"] == ["M08"] and t["rule_ids"] and t["case_ids"] and "M08" in t["sub_reports"]
    assert (p.reports_root / t["sub_reports"]["M08"] / "cases.json").is_file()  # observación + evidencia del sub-reporte


def _free_closed_port() -> int:
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_Y06_reason_codes_separate_missing_access_from_missing_capability(tmp_path, monkeypatch):
    from verificador_mcp.contracts import ReasonCode, infer_reason_code

    # capacidad inexistente: se simula que la sonda de autorización no está registrada
    from verificador_mcp.checks import base as base_mod
    from verificador_mcp.probes import registry as reg_mod

    monkeypatch.setattr(reg_mod, "HTTP_PROBES", {k: v for k, v in reg_mod.HTTP_PROBES.items() if k != "authz-probe"})
    monkeypatch.setattr(base_mod, "IMPLEMENTED_PROBES", set(base_mod.IMPLEMENTED_PROBES) - {"authz-probe"})
    p, r = make_target(tmp_path / "a", reference={"M05": {}}, active_tests=True, test_profiles=("tp1",))
    _, cases, _ = run_check(p, r, "M05", CAT)
    probe = [c for c in cases if c.status.value == "not_executed" and c.reason and "no registrada" in c.reason]
    assert probe and {c.reason_code for c in probe} == {ReasonCode.CAPABILITY_NOT_IMPLEMENTED}
    # adaptador existente pero sin acceso al destino real: la sonda TLS no conecta
    ref = {"M11": {"tls_baseline": {"min_version": "TLSv1.2"}, "endpoints": [{"host": "127.0.0.1", "port": _free_closed_port()}]}}
    p, r = make_target(tmp_path / "b", reference=ref, active_tests=True, test_profiles=("tp1",))
    _, cases, _ = run_check(p, r, "M11", CAT)
    access = [c for c in cases if c.reason and "sin acceso" in c.reason]
    assert access and {c.reason_code for c in access} == {ReasonCode.TARGET_ACCESS_MISSING}
    # evidencia ausente es otra causa distinta de las anteriores
    assert infer_reason_code("evidencia no aportada") is ReasonCode.EVIDENCE_NOT_PROVIDED
    assert infer_reason_code("sin baseline") is ReasonCode.REFERENCE_MISSING
    assert infer_reason_code("artefacto 'x' distinto del examinado") is ReasonCode.EVIDENCE_SCOPE_MISMATCH
    assert infer_reason_code(None) is None


def test_T17_snapshot_digest_is_recorded_and_mismatch_never_passes(tmp_path):
    import json as _json

    ref = {"M04": {"baseline": {"argon2": {"m_min": 19456, "t_min": 2, "p_min": 1}}}}
    ev = {"credentials.json": [{"user": "a", "stored": ARGON}]}
    p, r = make_target(tmp_path / "a", reference=ref, evidence=ev, app={"x.py": "x = 1\n"})
    res, _, ctx = run_check(p, r, "M04", CAT)
    digest = ctx["repository_digest"]
    assert digest and ctx["repository_files"] >= 1 and ctx["artifact_digest_match"] is None
    assert any("artifact_digest" in x for x in res.limitations)  # sin digest esperado se declara el límite
    assert res.technical_result is R.pass_
    # digest esperado correcto: sin aviso de discrepancia
    ok_ref = dict(ref, artifact_digest=digest)
    p, r = make_target(tmp_path / "a", reference=ok_ref, evidence=ev, app={"x.py": "x = 1\n"})
    res, _, ctx = run_check(p, r, "M04", CAT)
    assert ctx["artifact_digest_match"] is True and res.technical_result is R.pass_
    # snapshot distinto del declarado: un pass no se hereda
    p, r = make_target(tmp_path / "b", reference=dict(ref, artifact_digest=digest), evidence=ev, app={"x.py": "x = 2\n"})
    res, _, ctx = run_check(p, r, "M04", CAT)
    assert ctx["artifact_digest_match"] is False and res.technical_result is R.inconclusive
    assert any("no coincide" in x for x in res.limitations)
    _json.dumps(ctx)


def test_manifest_does_not_overstate_point_coverage():
    m = build_manifest(CAT)
    s = m["summary"]
    assert "points_fully_tested" not in s and s["points_with_point_evaluator"] == len(EVALUATORS) and s["points_without_dedicated_evaluator"] == s["points_total"] - len(EVALUATORS)
    assert all(p["requirement_coverage"] == "partial" and ("no_point_evaluator" in p["implementation_gap"]) == (pid not in EVALUATORS) for pid, p in m["points"].items())
    assert all(p["implementation_state"] in ("rules_implemented_tested", "rules_implemented_partially_tested", "not_implemented") for p in m["points"].values())
