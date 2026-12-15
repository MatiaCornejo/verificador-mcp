"""Cierre de brechas de predicado (SPEC §29): reglas de metadatos derivadas del texto de cada punto. Operadores fijan los campos; nunca se juzga suficiencia."""
from pathlib import Path

from helpers import envelope, make_target
from test_phase5_rules import by, case, run
from verificador_mcp.catalog import Catalog
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")


def st(cases, rule):
    return [c.status.value for c in by(cases, rule)]


def test_M09_RETENTION_RULE_INCOMPLETE_defective_and_correct(tmp_path):
    full = {"days": 90, "trigger": "cierre de la cuenta", "action": "eliminar", "exceptions": []}
    res, ok = run(tmp_path / "a", "M09", {"M09": {"retention": full}})
    assert st(ok, "M09.RETENTION_RULE_INCOMPLETE") == ["passed"] and any("extensión propuesta" in l and "F05.I01" in l for l in res.limitations)
    _, bad = run(tmp_path / "b", "M09", {"M09": {"retention": {"days": 90, "exceptions": []}}})
    c = by(bad, "M09.RETENTION_RULE_INCOMPLETE")[0]
    assert c.status.value == "review_required" and "disparador" in c.observed and "acción" in c.observed and "excepciones" not in c.observed
    _, noexc = run(tmp_path / "c", "M09", {"M09": {"retention": {**full, "exceptions": None}}})  # sin declarar excepciones: falta
    assert "excepciones" in by(noexc, "M09.RETENTION_RULE_INCOMPLETE")[0].observed
    _, none = run(tmp_path / "d", "M09", {"M09": {}})  # sin regla de retención no se inventa
    assert not by(none, "M09.RETENTION_RULE_INCOMPLETE")


def test_M09_EXCEPTION_DECISION_MISSING_defective_and_correct(tmp_path):
    ev = lambda **o: case("erasure-cases.json", "M09", "copy_state", copy_id="db", state="exception", **o)
    _, ok = run(tmp_path / "a", "M09", {"M09": {"copy_map": [{"copy_id": "db"}]}}, ev(exception_ref="DEC-4", review_ref="REV-2"))
    assert st(ok, "M09.EXCEPTION_DECISION_MISSING") == ["passed"]
    _, bad = run(tmp_path / "b", "M09", {"M09": {"copy_map": [{"copy_id": "db"}]}}, ev(exception_ref="DEC-4"))
    assert st(bad, "M09.EXCEPTION_DECISION_MISSING") == ["review_required"]
    _, other = run(tmp_path / "c", "M09", {"M09": {"copy_map": [{"copy_id": "db"}]}}, case("erasure-cases.json", "M09", "copy_state", copy_id="db", state="deleted"))
    assert not by(other, "M09.EXCEPTION_DECISION_MISSING")  # solo las copias en excepción


def test_M08_NOTICE_METADATA_INCOMPLETE_and_CATALOG_ENTRY_INCOMPLETE(tmp_path):
    notice = lambda **o: case("consent-cases.json", "M08", "notice_link", notice_version="v3", capture_point_version="v3", link_accessible=True, **o)
    _, ok = run(tmp_path / "a", "M08", {}, notice(published_at="2026-01-02", owner="DPO"))
    assert st(ok, "M08.NOTICE_METADATA_INCOMPLETE") == ["passed"]
    _, bad = run(tmp_path / "b", "M08", {}, notice(published_at="2026-01-02"))
    assert "responsable" in by(bad, "M08.NOTICE_METADATA_INCOMPLETE")[0].observed
    t = {"treatment_id": "T1", "purpose_id": "P1", "legal_basis_ref": "B", "application": "a", "scope": "s"}
    _, miss = run(tmp_path / "c", "M08", {"M08": {"treatments": [t], "catalog_required_fields": ["status", "reviewed_at"]}})
    assert st(miss, "M08.CATALOG_ENTRY_INCOMPLETE") == ["review_required"]
    _, full = run(tmp_path / "d", "M08", {"M08": {"treatments": [{**t, "status": "vigente", "reviewed_at": "2026-02-01"}], "catalog_required_fields": ["status", "reviewed_at"]}})
    assert st(full, "M08.CATALOG_ENTRY_INCOMPLETE") == ["passed"]
    _, undeclared = run(tmp_path / "e", "M08", {"M08": {"treatments": [t]}})
    assert not by(undeclared, "M08.CATALOG_ENTRY_INCOMPLETE")


def test_M01_INVENTORY_METADATA_INCOMPLETE_defective_and_correct(tmp_path):
    from test_m01_m03_m04 import FULL_INV, m01

    def go(tmp, extra, required):
        inventory = [dict(x, **extra) for x in FULL_INV]
        p, r = m01(tmp, inventory=inventory)
        p.reference_root  # el campo del operador va en la referencia M01
        import json
        ref = json.loads((p.reference_root / "ref1.json").read_text())
        ref["M01"]["inventory_required_fields"] = required
        (p.reference_root / "ref1.json").write_text(json.dumps(ref))
        return run_check(p, r, "M01", CAT)[1]

    ok = go(tmp_path / "a", {"origin": "formulario", "necessity": "alta", "recipient": "interno", "retention": "90d"}, ["origin", "necessity", "recipient", "retention"])
    assert set(st(ok, "M01.INVENTORY_METADATA_INCOMPLETE")) == {"passed"}
    bad = go(tmp_path / "b", {"origin": "formulario"}, ["origin", "necessity", "recipient", "retention"])
    assert set(st(bad, "M01.INVENTORY_METADATA_INCOMPLETE")) == {"review_required"} and "necessity" in by(bad, "M01.INVENTORY_METADATA_INCOMPLETE")[0].observed


def test_M07_REQUEST_HISTORY_INCOMPLETE_defective_and_correct(tmp_path):
    ev = lambda events: case("rights-cases.json", "M07", "request_history", events=events)
    good = [{"type": "decision", "at": "2026-03-01", "actor": "dpo"}, {"type": "communication", "at": "2026-03-02", "actor": "soporte"}]
    _, ok = run(tmp_path / "a", "M07", {}, ev(good))
    assert st(ok, "M07.REQUEST_HISTORY_INCOMPLETE") == ["passed"]
    _, bad = run(tmp_path / "b", "M07", {}, ev([{"type": "decision", "at": "2026-03-01"}]))
    obs = by(bad, "M07.REQUEST_HISTORY_INCOMPLETE")[0].observed
    assert "actor" in obs and "sin eventos de communication" in obs


def test_M10_PROVIDER_OVERSIGHT_INCOMPLETE_defective_and_correct(tmp_path):
    from test_phase5_rules import dest

    full = dest(role="processor", contact="soporte@proveedor.example", incident_channel="correo", rights_channel="portal")
    _, ok = run(tmp_path / "a", "M10", {"M10": {"approved": [full]}})
    assert st(ok, "M10.PROVIDER_OVERSIGHT_INCOMPLETE") == ["passed"]
    _, bad = run(tmp_path / "b", "M10", {"M10": {"approved": [{**full, "incident_channel": ""}]}})
    assert "vía de incidentes" in by(bad, "M10.PROVIDER_OVERSIGHT_INCOMPLETE")[0].observed
    _, other = run(tmp_path / "c", "M10", {"M10": {"approved": [dest()]}})
    assert not by(other, "M10.PROVIDER_OVERSIGHT_INCOMPLETE")


def test_M12_incident_and_sast_metadata_rules_defective_and_correct(tmp_path):
    def cases(*items):
        return {"m12-cases.json": envelope("M12", [{"case_id": f"c{i}", "kind": k, "observations": o} for i, (k, o) in enumerate(items)])}

    _, ok = run(tmp_path / "a", "M12", {}, cases(
        ("incident_signal_definition", {"condition": "exfiltración", "origin": "SIEM", "receiver": "SOC"}),
        ("containment", {"actor": "ana", "at": "2026-03-01T10:00:00Z", "evidence_preserved": True}),
        ("communication_record", {"recipient_category": "titulares", "channel": "correo", "sent_at": "2026-03-02", "decision_ref": "DEC-9"}),
        ("build_report", {"report_type": "sast", "tool": "semgrep", "tool_version": "1.2", "scope": "src", "timestamp": "2026-03-01T00:00:00Z", "findings": []})))
    for rule in ("M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE", "M12.CONTAINMENT_EVIDENCE_INCOMPLETE", "M12.COMMUNICATION_RECORD_INCOMPLETE", "M12.SAST_EVIDENCE_INCOMPLETE"):
        assert st(ok, rule) == ["passed"], rule
    _, bad = run(tmp_path / "b", "M12", {}, cases(
        ("incident_signal_definition", {"condition": "exfiltración"}), ("containment", {"actor": "ana", "evidence_preserved": False}),
        ("communication_record", {"channel": "correo"}), ("build_report", {"report_type": "sast", "tool": "semgrep"})))
    for rule in ("M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE", "M12.CONTAINMENT_EVIDENCE_INCOMPLETE", "M12.COMMUNICATION_RECORD_INCOMPLETE", "M12.SAST_EVIDENCE_INCOMPLETE"):
        assert st(bad, rule) == ["review_required"], rule
    assert "antecedentes preservados" in by(bad, "M12.CONTAINMENT_EVIDENCE_INCOMPLETE")[0].observed


def test_closed_gaps_no_longer_unsupported_and_sast_report_satisfies_f10_i04_subcriterion(tmp_path):
    from test_card_trace import build, card, pr
    from verificador_mcp.contracts import TechnicalResult as R
    from verificador_mcp.point_eval import SPECS

    names = {n for c in SPECS.values() for n, r in c if r is None}
    assert not names & {"fecha y responsable del aviso", "historial de decisiones y comunicaciones", "constancias de comunicación", "medidas y pruebas vinculadas"}
    ref = {"M12": {"expected_artifact_digest": "sha256:aaa", "blocking_severities": ["high"], "max_advisory_age_days": 7}}
    sast = build(report_type="sast")
    i04 = pr(card(tmp_path / "a", "F10", ["F10.I04"], reference=ref, evidence=sast), "F10.I04")
    crit = {s["criterion"]: s["status"] for s in i04.subcriteria}
    assert crit["SAST"] == "passed" and i04.technical_result is not R.pass_  # sigue sin pasar: falta SCA, secretos, etc.
