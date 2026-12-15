import json
from pathlib import Path

import pytest

from helpers import REV, envelope, make_target
from verificador_mcp.capabilities import build_capabilities
from verificador_mcp.card import run_card
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import CardRequest, TraceabilityRequest, TechnicalResult as R
from verificador_mcp.point_map import TABLE, point_rules
from verificador_mcp.registry import implemented_checks
from verificador_mcp.runner import PolicyError
from verificador_mcp.traceability import run_traceability

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
EFF0 = {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}


def card(tmp, card_id, point_ids=None, **kw):
    p, r = make_target(tmp, **kw)
    req = CardRequest(**{**r.model_dump(), "card_id": card_id, "point_ids": point_ids})
    return run_card(p, req, CAT)[0]


def pr(res, pid):
    return next(x for x in res.point_results if x.point_id == pid)


# --- X01 / Y09: cada punto tiene ID, origen, clasificación y regla ---------
def test_X01_every_point_has_executor_rules_within_catalog():
    rules = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    assert set(TABLE) == set(CAT.points) and len(TABLE) == 112
    kinds = [p["source_kind"] for p in CAT.points.values()]
    assert kinds.count("implementation_property") == 64 and kinds.count("test_scenario") == 48
    for pid, p in CAT.points.items():
        fam, rs = point_rules(pid)
        assert fam and rs and set(rs) <= rules, pid
        assert {r.split(".")[0] for r in rs} <= set(p["check_ids"]), pid
        assert p["source_text"] and p["human_residual"] is not None and p["automation"]


# --- X02: subconjunto no afirma ficha completa ------------------------------
def test_X02_subset_never_claims_full_card(tmp_path):
    res = card(tmp_path, "F02", ["F02.P02"], reference={"M08": {}})
    assert res.subset is True and res.selected_points == ["F02.P02"]
    assert any("no se declara cobertura de la ficha completa" in x for x in res.limitations)
    assert res.technical_coverage["test_scenarios"]["in_scope"] == 1
    assert res.technical_coverage["implementation_properties"]["in_scope"] == 0


def test_point_ids_validated_against_card(tmp_path):
    with pytest.raises(PolicyError):
        card(tmp_path, "F02", ["F01.I01"])
    with pytest.raises(PolicyError):
        card(tmp_path / "b", "F02", [])
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        card(tmp_path / "c", "F99")


def test_full_card_reports_I_and_P_separately(tmp_path):
    res = card(tmp_path, "F02")
    cov = res.technical_coverage
    assert cov["implementation_properties"]["in_scope"] == 6 and cov["test_scenarios"]["in_scope"] == 5
    assert res.subset is False


# --- X03: evento antiguo / duplicado; conector ausente visible --------------
def consent(final, allowed, dup=0, **kw):
    obs = {"events": [{"version": 1, "type": "grant"}, {"version": 2, "type": "withdraw"}], "final_state": final, "optional_use_allowed": allowed, "duplicate_effects": dup}
    obs.update(kw)
    return {"consent-cases.json": envelope("M08", [{"case_id": "c1", "kind": "consent_sequence", "observations": obs}])}


def test_X03_old_event_reactivating_consent_fails(tmp_path):
    res = card(tmp_path, "F02", ["F02.P02"], reference={"M08": {}}, evidence=consent("granted", True))
    assert pr(res, "F02.P02").technical_result is R.fail


def test_X03_old_event_ignored_passes_and_duplicate_effects_fail(tmp_path):
    ok = card(tmp_path / "a", "F02", ["F02.P02"], reference={"M08": {}}, evidence=consent("withdrawn", False))
    assert pr(ok, "F02.P02").technical_result is R.pass_
    dup = card(tmp_path / "b", "F02", ["F02.P02"], reference={"M08": {}}, evidence=consent("withdrawn", False, dup=2))
    assert pr(dup, "F02.P02").technical_result is R.fail


def test_X03_missing_connector_is_not_hidden(tmp_path):
    res = card(tmp_path, "F02", ["F02.P03"], reference={"M08": {}})
    p = pr(res, "F02.P03")
    assert p.technical_result is R.inconclusive and any("sin material" in o for o in p.observed)


def test_consent_propagation_consumer_down(tmp_path):
    ev = consent("withdrawn", False, consumer_down=True, propagation_reported_complete=True)
    res = card(tmp_path, "F02", ["F02.P03"], reference={"M08": {}}, evidence=ev)
    assert pr(res, "F02.P03").technical_result is R.fail


# --- X04 -------------------------------------------------------------------
def test_X04_permissive_defaults_extra_field_and_notice_version(tmp_path):
    ev = {"authz-cases.json": envelope("M05", [
        {"case_id": "d", "kind": "defaults", "observations": {"effective": {"profile_public": True, "marketing": False}}},
        {"case_id": "m", "kind": "mass_assignment", "submitted_extra_fields": ["role"], "persisted_fields": ["name", "role"], "response_fields": []}]),
        "consent-cases.json": envelope("M08", [{"case_id": "n", "kind": "notice_link", "observations": {"link_accessible": True, "notice_version": "v1", "capture_point_version": "v2"}}])}
    ref = {"M05": {"privacy_defaults": {"profile_public": False, "marketing": False}}, "M08": {}}
    res = card(tmp_path, "F03", ["F03.P01", "F03.P02", "F03.I04"], reference=ref, evidence=ev)
    assert all(pr(res, p).technical_result is R.fail for p in ("F03.P01", "F03.P02", "F03.I04"))


# --- X05 / X06 / X07 / X08 / X09 -------------------------------------------
def test_X05_revoked_session_and_audit_tamper(tmp_path):
    ev = {"authz-cases.json": envelope("M05", [{"case_id": "s", "kind": "stale_authorization", "status_code": 200, "effects": EFF0},
                                               {"case_id": "m", "kind": "mass_assignment", "submitted_extra_fields": [], "persisted_fields": [], "response_fields": []}]),
          "observability-cases.json": envelope("M02", [{"case_id": "a", "kind": "audit_tamper", "observations": {"modification_attempt_succeeded": True}}])}
    res = card(tmp_path, "F04", ["F04.P02", "F04.P04"], reference={"M05": {}, "M02": {"canaries": [], "sinks": []}, "M11": {}}, evidence=ev)
    assert pr(res, "F04.P02").technical_result is R.fail
    assert pr(res, "F04.P04").technical_result is R.fail


def test_X06_retention_start_moved_and_false_completion(tmp_path):
    ev = {"erasure-cases.json": envelope("M09", [
        {"case_id": "r", "kind": "retention_boundary", "observations": {"evaluated_at": "2026-12-01", "start_event_date": "2026-01-01", "observed_action": "expired", "ordinary_update_moved_start": True}},
        {"case_id": "c1", "kind": "copy_state", "observations": {"copy_id": "db", "state": "pending_expiry", "residual_accessible": False}},
        {"case_id": "rc", "kind": "receipt", "observations": {"reported_status": "completed"}},
        {"case_id": "ct", "kind": "control_subject", "observations": {"control_intact": True}}])}
    ref = {"M09": {"retention": {"days": 90}, "copy_map": [{"copy_id": "db"}]}}
    res = card(tmp_path, "F05", ["F05.I01", "F05.I04"], reference=ref, evidence=ev)
    assert pr(res, "F05.I01").technical_result is R.fail  # inicio desplazado sin regla
    assert pr(res, "F05.I04").technical_result is R.fail  # completado con destino pendiente


def test_X07_incident_alert_configured_vs_received(tmp_path):
    cfg_only = {"case_id": "i", "kind": "incident_signal", "observations": {"signal_id": "S1", "correlation_id": "S1", "folio": None, "received_at": None}}
    got = {"case_id": "i", "kind": "incident_signal", "observations": {"signal_id": "S1", "correlation_id": "S1", "folio": "F-1", "received_at": "2026-10-20T10:00:00Z", "internal_time_s": 4}}
    bad = card(tmp_path / "a", "F07", ["F07.P01"], reference={"M12": {}}, evidence={"m12-cases.json": envelope("M12", [cfg_only])})
    good = card(tmp_path / "b", "F07", ["F07.P01"], reference={"M12": {}}, evidence={"m12-cases.json": envelope("M12", [got])})
    assert pr(bad, "F07.P01").technical_result is R.fail and pr(good, "F07.P01").technical_result is R.inconclusive
    assert pr(good, "F07.P01").human_review_status.value == "pending"


def test_X08_provider_extra_field_and_credential_after_exit(tmp_path):
    ev = {"traffic-cases.json": envelope("M10", [{"case_id": "o", "kind": "outbound", "observations": {"destination": "api.crm.io", "fields": ["email", "ssn"]}},
                                                 {"case_id": "x", "kind": "provider_exit", "observations": {"old_config_active": False, "credentials_valid": True}}]),
          "crypto-cases.json": envelope("M11", [{"case_id": "k", "kind": "credential_revocation", "observations": {"revoked_still_valid": True}}])}
    ref = {"M10": {"approved": [{"destination_key": "api.crm.io", "fields": ["email"], "region": "cl", "region_source": "documented"}]}, "M11": {}}
    res = card(tmp_path, "F08", ["F08.P01", "F08.P03", "F08.P04"], reference=ref, evidence=ev)
    assert pr(res, "F08.P01").technical_result is R.fail
    assert pr(res, "F08.P03").technical_result is R.fail
    assert pr(res, "F08.P04").technical_result is not R.pass_


def test_X09_age_rule_uses_provided_values_never_invents(tmp_path):
    ev = {"authz-cases.json": envelope("M05", [{"case_id": "a1", "kind": "age_boundary", "observations": {"age": 13, "allowed": True}},
                                               {"case_id": "a2", "kind": "age_boundary", "observations": {"age": 14, "allowed": True}}])}
    with_rule = card(tmp_path / "a", "F09", ["F09.P03"], reference={"M05": {"age_rule": {"min_age": 14}}}, evidence=ev)
    assert pr(with_rule, "F09.P03").technical_result is R.fail  # 13 años con acceso
    no_rule = card(tmp_path / "b", "F09", ["F09.P03"], reference={"M05": {}}, evidence=ev)
    assert pr(no_rule, "F09.P03").technical_result is R.review_required


# --- X10: reporte SAST/SCA no acredita F10 ---------------------------------
def build(**o):
    d = {"artifact_digest": "sha256:aaa", "tool": "semgrep", "tool_version": "1.2", "scope": "src", "timestamp": "2026-10-20T00:00:00Z", "findings": []}
    d.update(o)
    return {"m12-cases.json": envelope("M12", [{"case_id": "b", "kind": "build_report", "observations": d}])}


def test_X10_build_reports(tmp_path):
    ref = {"M12": {"expected_artifact_digest": "sha256:aaa", "blocking_severities": ["high"], "max_advisory_age_days": 7}}
    ok = card(tmp_path / "a", "F10", ["F10.P02"], reference=ref, evidence=build())
    assert pr(ok, "F10.P02").technical_result is R.inconclusive
    other = card(tmp_path / "b", "F10", ["F10.P02"], reference=ref, evidence=build(artifact_digest="sha256:bbb"))
    assert pr(other, "F10.P02").technical_result is R.fail
    nover = card(tmp_path / "c", "F10", ["F10.I04"], reference=ref, evidence=build(tool_version=None))
    assert pr(nover, "F10.I04").technical_result is not R.pass_
    stale = card(tmp_path / "d", "F10", ["F10.I04"], reference=ref, evidence=build(report_type="sca", advisory_db_date="2026-01-01"))
    assert pr(stale, "F10.I04").technical_result is not R.pass_
    nodate = card(tmp_path / "e", "F10", ["F10.I04"], reference=ref, evidence=build(report_type="sca"))
    assert pr(nodate, "F10.I04").technical_result is not R.pass_
    vuln = card(tmp_path / "f", "F10", ["F10.I05"], reference=ref, evidence=build(findings=[{"id": "CVE-X", "severity": "high"}]))
    assert pr(vuln, "F10.I05").technical_result is R.fail


# --- X14: evidencia compartida no son ejecuciones independientes -----------
def test_X14_shared_evidence_not_counted_as_independent(tmp_path):
    ev = consent("withdrawn", False)
    res = card(tmp_path, "F02", ["F02.I04", "F02.P02", "F02.P05"], reference={"M08": {}}, evidence=ev)
    assert res.point_case_links > res.distinct_cases >= 1


# --- X15: vínculo válido no cierra la revisión humana ----------------------
def test_X15_human_review_stays_pending_when_everything_passes(tmp_path):
    res = card(tmp_path, "F02", ["F02.P05"], reference={"M08": {}}, evidence=consent("withdrawn", False))
    p = pr(res, "F02.P05")
    assert p.technical_result is R.pass_ and p.human_review_status.value == "pending"
    assert res.legal_conclusion == "not_determined" and res.human_review_items


# --- Trazabilidad: X11, X12, X13, X16 --------------------------------------
def trace(tmp, trace_ref=None, **req):
    ref = {"trace": trace_ref} if trace_ref is not None else {}
    p, r = make_target(tmp, reference=ref)
    return run_traceability(p, TraceabilityRequest(**{**r.model_dump(), **req}), CAT)


def link(**o):
    d = {"mapping_id": "TR05", "standard": "OWASP_ASVS", "edition": "5.0.0", "identifier": "v5.0.0-11.4.2", "platform": "web", "rule_ids": ["M04.PLAINTEXT_PASSWORD"],
         "justification": "KDF", "tested": True, "evidence": {"artifact_revision": REV, "surface": "web"}}
    d.update(o)
    return d


def errs(res):
    return {f["error"] for f in res["findings"]}


def test_X16_nine_families_and_pending_atomic_declared():
    assert len(CAT.families) == 9 and set(CAT.families) == {f"TR0{i}" for i in range(1, 10)}


def test_X16_unselected_atomic_requirements_are_declared(tmp_path):
    res = trace(tmp_path)
    assert res["coverage"]["tr_selected"] == 9
    assert "GROUP_WITHOUT_ATOMIC_SELECTION" in errs(res) and res["technical_result"] == "review_required"
    assert res["legal_conclusion"] == "not_determined"


def test_X11_mixed_editions_unknown_reference_wrong_platform_api_only_evidence(tmp_path):
    links = [
        link(),
        link(identifier="v5.0.0-8.2.2", edition="4.0.3", rule_ids=["M05.CROSS_TENANT_ACCESS"], mapping_id="TR03"),
        link(identifier="v5.0.0-99.9.9", mapping_id="TR03", rule_ids=["M05.CROSS_TENANT_ACCESS"]),
        link(standard="OWASP_ASVS", identifier="v5.0.0-8.2.2", platform="mobile", mapping_id="TR03", rule_ids=["M05.CROSS_TENANT_ACCESS"], evidence={"artifact_revision": REV, "surface": "api"}),
    ]
    tr = {"pinned_editions": {"OWASP_ASVS": "5.0.0"}, "known_identifiers": {"OWASP_ASVS:5.0.0": ["v5.0.0-11.4.2", "v5.0.0-8.2.2"]}, "links": links}
    res = trace(tmp_path, tr, mapping_ids=["TR03", "TR05"])
    assert {"EDITION_MISMATCH", "UNKNOWN_REFERENCE", "WRONG_PLATFORM", "EVIDENCE_SCOPE_MISMATCH"} <= errs(res)
    assert res["technical_result"] == "fail"


def test_X12_asvs_chapter_is_not_atomic_requirement(tmp_path):
    tr = {"links": [link(identifier="ASVS V8", tested=True, rule_ids=["M05.CROSS_TENANT_ACCESS"], mapping_id="TR03")]}
    res = trace(tmp_path, tr, mapping_ids=["TR03"])
    assert "GROUP_WITHOUT_ATOMIC_SELECTION" in errs(res) and res["technical_result"] == "fail"


def test_X13_iso_27001_and_27002_remain_distinct(tmp_path):
    a = link(standard="ISO27001:2022:AnnexA", identifier="A.8.24", edition="2022", platform="web", mapping_id="TR05")
    b = link(standard="ISO27002:2022", identifier="8.24", edition="2022", platform="web", mapping_id="TR05")
    res = trace(tmp_path, {"links": [a, b]}, mapping_ids=["TR05"])
    keys = {(l["standard"], l["identifier"]) for l in res["links"]}
    assert keys == {("ISO27001:2022:AnnexA", "A.8.24"), ("ISO27002:2022", "8.24")}
    assert not any(f["error"] == "EDITION_MISMATCH" for f in res["findings"])  # no se fusionan por compartir numeración


def test_trace_rule_missing_and_unimplemented(tmp_path):
    tr = {"links": [link(rule_ids=[]), link(rule_ids=["M04.NO_EXISTE"], identifier="v5.0.0-8.2.3")]}
    res = trace(tmp_path, tr, mapping_ids=["TR05"])
    assert {"CRITERION_MISSING", "RULE_NOT_IMPLEMENTED"} <= errs(res)


def test_trace_subset_declares_exclusions(tmp_path):
    res = trace(tmp_path, mapping_ids=["TR05"])
    assert res["selection"]["out_of_scope_declared"] and "TR05" not in res["selection"]["out_of_scope_declared"]
    assert any("subconjunto" in x for x in res["limitations"])


def test_trace_unknown_mapping_id(tmp_path):
    assert "UNKNOWN_REFERENCE" in errs(trace(tmp_path, mapping_ids=["TR99"]))


# --- Y: cobertura legal y plataformas --------------------------------------
def test_Y01_every_control_has_technical_rules_and_human_part_separate():
    impl = implemented_checks()
    for cid, c in CAT.controls.items():
        assert c["check_ids"] and c["technical_validation"] and c["human_residual"], cid
        assert all(k in impl for k in c["check_ids"]), cid


def test_Y07_conditional_controls_C25_C26_C27_keep_support():
    for cid in ("C25", "C26", "C27"):
        assert CAT.controls[cid]["check_ids"] and all(k in implemented_checks() for k in CAT.controls[cid]["check_ids"])


def test_Y04_api_case_does_not_count_as_native_surface_and_Y06_missing_probe_not_missing_impl(tmp_path, monkeypatch):
    from verificador_mcp import capabilities as cap_mod

    monkeypatch.setattr(cap_mod, "IMPLEMENTED_PROBES", set(cap_mod.IMPLEMENTED_PROBES) - {"consent-probe"})  # simula una sonda aún no registrada
    p, _ = make_target(tmp_path)
    caps = build_capabilities(p.model_copy(update={"platforms": ["web", "api", "mobile", "desktop"]}), CAT)
    mob = [s for s in caps["platform_surfaces"] if s["platform"] == "mobile"]
    assert mob and all(s["support"] in ("static_manifest_inspection_only", "provided_evidence_only_no_device_connector") for s in mob)
    f = next(x for x in caps["card_points"] if x["point_id"] == "F02.P02")
    assert f["isolated_test"] == "not_available_no_probe" and f["missing_probes"] == ["consent-probe"]
    assert all(x["inspect"] == "static_and_provided_evidence" for x in caps["card_points"])


def test_Y08_family_refs_not_presented_as_atomic():
    for fam in CAT.families.values():
        assert fam["atomic_selection_required"] is True and fam["reference_granularity"].startswith("mixed")


def test_positive_control_is_required_for_horizontal_authz_point(tmp_path):
    base = [{"case_id": "a", "kind": "cross_subject", "status_code": 403, "effects": EFF0}, {"case_id": "b", "kind": "cross_tenant", "status_code": 404, "effects": EFF0}]
    without = card(tmp_path / "a", "F04", ["F04.P01"], reference={"M05": {}}, evidence={"authz-cases.json": envelope("M05", base)})
    assert pr(without, "F04.P01").technical_result is not R.pass_
    with_pc = card(tmp_path / "b", "F04", ["F04.P01"], reference={"M05": {}},
                   evidence={"authz-cases.json": envelope("M05", base + [{"case_id": "c", "kind": "positive_control", "status_code": 200, "own_data_returned": True}])})
    assert pr(with_pc, "F04.P01").technical_result is R.inconclusive
    assert "INCOMPLETE_SUBCRITERIA" in pr(with_pc, "F04.P01").acceptance_blockers


# --- Fase 3: evaluadores propios con subcriterios (F10.I04/I05/I06) ---------
def test_F10_point_evaluators_name_subcriteria_and_never_pass_without_full_coverage(tmp_path):
    ref = {"M12": {"expected_artifact_digest": "sha256:aaa", "blocking_severities": ["high"], "max_advisory_age_days": 7}}
    sca = build(report_type="sca", advisory_db_date="2026-10-20")
    i04 = pr(card(tmp_path / "a", "F10", ["F10.I04"], reference=ref, evidence=sca), "F10.I04")
    crit = {s["criterion"]: s for s in i04.subcriteria}
    assert i04.technical_result is not R.pass_ and crit["SCA ejecutado"]["status"] == "passed" and crit["SAST"]["status"] == "inconclusive"
    i06 = pr(card(tmp_path / "b", "F10", ["F10.I06"], reference=ref, evidence=build()), "F10.I06")
    assert i06.technical_result is R.pass_ and i06.subcriteria == [{"criterion": "digest del artefacto coincide", "status": "passed", "detail": "coincide"}]
    bad = pr(card(tmp_path / "c", "F10", ["F10.I06"], reference=ref, evidence=build(artifact_digest="sha256:bbb")), "F10.I06")
    assert bad.technical_result is R.fail and bad.subcriteria[0]["status"] == "failed"
    i05 = pr(card(tmp_path / "d", "F10", ["F10.I05"], reference=ref, evidence=build(findings=[{"id": "CVE-X", "severity": "high"}])), "F10.I05")
    names = {s["criterion"]: s["status"] for s in i05.subcriteria}
    assert i05.technical_result is R.fail and names["hallazgos abiertos"] == "failed" and names["retest vinculado a la corrección"] == "inconclusive"
    clean = pr(card(tmp_path / "e", "F10", ["F10.I05"], reference=ref, evidence=build()), "F10.I05")
    assert clean.technical_result is not R.fail and "hallazgos abiertos" not in {s["criterion"] for s in clean.subcriteria}
    # un escenario P declara su parte no cubierta sin bloquear el resultado que fijan las pruebas de aceptación
    p02 = pr(card(tmp_path / "f", "F10", ["F10.P02"], reference=ref, evidence=build()), "F10.P02")
    assert p02.technical_result is R.inconclusive and {s["status"] for s in p02.subcriteria} == {"passed", "not_covered"}


def test_F03_F04_F05_F08_point_evaluators_use_only_mapped_rules_and_name_gaps(tmp_path):
    from verificador_mcp.point_eval import EVALUATORS, GAP, SPECS

    assert all(pid in TABLE for pid in SPECS) and {p.split(".")[0] for p in SPECS} == {f"F{n:02d}" for n in range(1, 11)}
    for pid, crits in SPECS.items():
        mapped = set(point_rules(pid)[1])
        used = {r for _, rs in crits for r in (rs or [])}
        assert used <= mapped, (pid, used - mapped)  # un evaluador no añade reglas fuera del mapeo del punto
        assert used >= mapped - {"M05.POSITIVE_CONTROL"} or pid in ("F03.I05",), (pid, mapped - used)  # ni deja reglas mapeadas sin criterio
        assert pid in EVALUATORS
    # un punto con criterio sin regla nunca es pass, aunque las reglas pasen: queda unsupported y se nombra
    res = pr(card(tmp_path / "a", "F04", ["F04.I05"], reference={}, evidence={}), "F04.I05")
    gap = [s for s in res.subcriteria if s["status"] == "unsupported"]
    assert res.technical_result is not R.pass_ and gap and gap[0]["criterion"].startswith("rutas de migración")
    assert all(rs is not GAP for _, rs in SPECS["F05.I02"])  # F05.I02 no tiene brechas declaradas


def test_every_test_scenario_has_an_evaluator_that_names_its_required_evidence(tmp_path):
    from verificador_mcp.point_eval import EVALUATORS, GAP, P_SPECS, SPECS

    assert set(EVALUATORS) == set(TABLE) and len(EVALUATORS) == 112  # los 112 puntos tienen evaluador propio
    assert len(P_SPECS) == 48 and all(".P" in pid for pid in P_SPECS)
    for pid, crits in P_SPECS.items():
        assert {r for _, rs in SPECS[pid] for r in (rs or [])} == set(point_rules(pid)[1]), pid  # ni sobra ni falta ninguna regla mapeada
    # sin evidencia, un escenario nunca es pass y sus subcriterios quedan nombrados
    res = pr(card(tmp_path / "a", "F04", ["F04.P01", "F04.P03"], reference={}, evidence={}), "F04.P01")
    assert res.technical_result is not R.pass_ and {s["criterion"] for s in res.subcriteria} >= {"titular ajeno sin acceso", "operaciones anidadas y masivas"}
    assert {s["status"] for s in res.subcriteria if s["criterion"] == "operaciones anidadas y masivas"} == {"not_covered"}  # declarado, sin bloquear
