"""Fase 5: reglas de extensión propuestas (fuera del SPEC v2.2; requieren aprobación de privacidad/Legal)."""
from pathlib import Path

from helpers import envelope, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")


def run(tmp, check, reference, evidence=None):
    p, r = make_target(tmp, reference=reference, evidence=evidence or {"x.txt": "x"})
    res, cases, _ = run_check(p, r, check, CAT)
    return res, cases


def by(cases, rule):
    return [c for c in cases if c.rule_id == rule]


def mfa(role, required, cid="m1"):
    return {"authz-cases.json": envelope("M05", [{"case_id": cid, "kind": "mfa_config", "observations": {"role": role, "mfa_required": required}}])}


def test_M05_PRIVILEGED_MFA_NOT_EVIDENCED_defective_and_correct(tmp_path):
    ref = {"M05": {"privileged_roles": ["admin"]}}
    _, bad = run(tmp_path / "a", "M05", ref, mfa("admin", False))
    assert [c.status.value for c in by(bad, "M05.PRIVILEGED_MFA_NOT_EVIDENCED")] == ["failed"]
    res, ok = run(tmp_path / "b", "M05", ref, mfa("admin", True))
    assert [c.status.value for c in by(ok, "M05.PRIVILEGED_MFA_NOT_EVIDENCED")] == ["passed"]
    assert any("extensión propuesta" in l and "PRIVILEGED_MFA_NOT_EVIDENCED" in l for l in res.limitations)  # se declara como extensión


def test_M05_PRIVILEGED_MFA_NOT_EVIDENCED_without_evidence_or_declaration(tmp_path):
    ref = {"M05": {"privileged_roles": ["admin", "soporte"]}}
    _, miss = run(tmp_path / "a", "M05", ref, mfa("admin", True))  # falta el rol soporte
    st = {c.case_id.split("-")[-1]: c.status.value for c in by(miss, "M05.PRIVILEGED_MFA_NOT_EVIDENCED")}
    assert st == {"m1": "passed", "soporte": "inconclusive"}
    _, none = run(tmp_path / "b", "M05", ref)  # sin authz-cases.json: nunca pass
    assert {c.status.value for c in by(none, "M05.PRIVILEGED_MFA_NOT_EVIDENCED")} == {"inconclusive"}
    _, undeclared = run(tmp_path / "c", "M05", {"M05": {}}, mfa("admin", False))  # sin privileged_roles: no se inventa la lista
    assert not by(undeclared, "M05.PRIVILEGED_MFA_NOT_EVIDENCED")
    _, other = run(tmp_path / "d", "M05", ref, mfa("auditor", True))
    assert "review_required" in {c.status.value for c in by(other, "M05.PRIVILEGED_MFA_NOT_EVIDENCED")}


def test_M12_APPLICABILITY_RECORD_INCOMPLETE_defective_and_correct(tmp_path):
    full = {"assumption_id": "A1", "category": "health", "applicability": "required", "scope": "app", "role": "responsable", "population": "pacientes", "approver": "dpo"}
    ref = lambda a: {"M12": {"assumptions": [a], "applicability_required_fields": ["role", "population", "approver"]}}
    _, ok = run(tmp_path / "a", "M12", ref(full))
    assert [c.status.value for c in by(ok, "M12.APPLICABILITY_RECORD_INCOMPLETE")] == ["passed"]
    res, bad = run(tmp_path / "b", "M12", ref({**full, "population": "", "approver": None}))
    c = by(bad, "M12.APPLICABILITY_RECORD_INCOMPLETE")[0]
    assert c.status.value == "review_required" and "population" in c.observed and "approver" in c.observed
    assert any("extensión propuesta" in l for l in res.limitations)
    _, undeclared = run(tmp_path / "c", "M12", {"M12": {"assumptions": [full]}})  # el operador no fijó los campos: regla no evaluada
    assert not by(undeclared, "M12.APPLICABILITY_RECORD_INCOMPLETE")


def test_F04_I03_and_F09_I01_use_the_new_extension_rules():
    from verificador_mcp.point_eval import SPECS
    from verificador_mcp.point_map import point_rules

    assert "M05.PRIVILEGED_MFA_NOT_EVIDENCED" in point_rules("F04.I03")[1] and "M12.APPLICABILITY_RECORD_INCOMPLETE" in point_rules("F09.I01")[1]
    assert not any(rs is None and "MFA" in n for n, rs in SPECS["F04.I03"])
    assert not any(rs is None and "aplicabilidad" in n for n, rs in SPECS["F09.I01"])


# --- G18 (M01) y G12 (M10) -----------------------------------------------------
def test_M01_CHANGE_DECISION_MISSING_defective_and_correct(tmp_path):
    from test_m01_m03_m04 import DEST, FULL_INV, m01

    def run_inv(tmp, **mods):
        inventory = [dict(x) for x in FULL_INV]
        inventory[0].update(mods)
        p, r = m01(tmp, inventory=inventory)
        res, cases, _ = run_check(p, r, "M01", CAT)
        return res, by(cases, "M01.CHANGE_DECISION_MISSING")

    res, bad = run_inv(tmp_path / "a", change_status="new")
    assert [c.status.value for c in bad] == ["review_required"] and "sin decision_ref" in bad[0].observed
    assert any("extensión propuesta" in l and "CHANGE_DECISION_MISSING" in l for l in res.limitations)
    _, ok = run_inv(tmp_path / "b", change_status="modified", decision_ref="DEC-7")
    assert [c.status.value for c in ok] == ["passed"]
    _, unmarked = run_inv(tmp_path / "c")  # sin change_status no se infiere que sea nuevo
    assert not unmarked
    p, r = m01(tmp_path / "d", dests=[{**DEST[0], "change_status": "new"}])  # también destinos
    _, cases, _ = run_check(p, r, "M01", CAT)
    assert [c.status.value for c in by(cases, "M01.CHANGE_DECISION_MISSING")] == ["review_required"]


def dest(**kw):
    d = {"destination_key": "api.stripe.com", "purpose": "pagos", "owner": "team", "fields": [], "region": "cl", "region_source": "documented"}
    d.update(kw)
    return d


def test_M10_REGION_OUTSIDE_ALLOWED_defective_and_correct(tmp_path):
    ref = lambda d, allowed=("cl",): {"M10": {"approved": [d], "allowed_regions": list(allowed)}}
    res, ok = run(tmp_path / "a", "M10", ref(dest()))
    assert [c.status.value for c in by(ok, "M10.REGION_OUTSIDE_ALLOWED")] == ["passed"]
    assert any("extensión propuesta" in l for l in res.limitations)
    _, out = run(tmp_path / "b", "M10", ref(dest(region="us")))
    c = by(out, "M10.REGION_OUTSIDE_ALLOWED")[0]
    assert c.status.value == "review_required" and "principal: us" in c.observed and "humana" in c.observed
    _, rep = run(tmp_path / "c", "M10", ref(dest(replication_regions=["eu"], support_access=["us"], subprocessors=[{"name": "cdn", "region": "sg"}])))
    obs = by(rep, "M10.REGION_OUTSIDE_ALLOWED")[0].observed
    assert "réplica: eu" in obs and "soporte: us" in obs and "subencargado cdn: sg" in obs
    _, unknown = run(tmp_path / "d", "M10", ref(dest(region=None, region_source="inferred")))
    assert [c.status.value for c in by(unknown, "M10.REGION_OUTSIDE_ALLOWED")] == ["inconclusive"]  # la ubicación no se infiere
    _, none = run(tmp_path / "e", "M10", {"M10": {"approved": [dest(region="us")]}})  # sin allowed_regions no se inventa la lista
    assert not by(none, "M10.REGION_OUTSIDE_ALLOWED")


# --- Reglas derivadas de la ley (arts. 14 quinquies a, 16 ter, 15 bis, 8° bis) y G17 -------------
def case(check_file, check, kind, cid="c1", **obs):
    return {check_file: envelope(check, [{"case_id": cid, "kind": kind, "observations": obs}])}


def test_M11_AT_REST_ENCRYPTION_NOT_EVIDENCED_defective_and_correct(tmp_path):
    ev = lambda **o: case("crypto-cases.json", "M11", "data_store", store_id="db1", holds_classified_data=True, **o)
    res, ok = run(tmp_path / "a", "M11", {}, ev(at_rest_protection="encryption", evidence_ref="cfg:kms"))
    assert [c.status.value for c in by(ok, "M11.AT_REST_ENCRYPTION_NOT_EVIDENCED")] == ["passed"]
    assert any("extensión propuesta" in l and "art. 14 quinquies" in l for l in res.limitations)
    _, none = run(tmp_path / "b", "M11", {}, ev(at_rest_protection="none"))
    assert [c.status.value for c in by(none, "M11.AT_REST_ENCRYPTION_NOT_EVIDENCED")] == ["failed"]
    _, undeclared = run(tmp_path / "c", "M11", {}, ev())  # sin declaración: candidato, no pass
    assert [c.status.value for c in by(undeclared, "M11.AT_REST_ENCRYPTION_NOT_EVIDENCED")] == ["review_required"]
    _, noref = run(tmp_path / "d", "M11", {}, ev(at_rest_protection="pseudonymization"))  # declarado sin evidencia
    assert [c.status.value for c in by(noref, "M11.AT_REST_ENCRYPTION_NOT_EVIDENCED")] == ["review_required"]
    _, nodata = run(tmp_path / "e", "M11", {}, case("crypto-cases.json", "M11", "data_store", store_id="cache", holds_classified_data=False))
    assert not by(nodata, "M11.AT_REST_ENCRYPTION_NOT_EVIDENCED")


def test_M08_BIOMETRIC_NOTICE_INCOMPLETE_defective_and_correct(tmp_path):
    full = dict(system="lector-x", purpose="control de acceso", period="12 meses", rights_channel="privacidad@dominio.cl")
    ev = lambda **o: case("consent-cases.json", "M08", "biometric_notice", **{**full, **o})
    res, ok = run(tmp_path / "a", "M08", {}, ev())
    assert [c.status.value for c in by(ok, "M08.BIOMETRIC_NOTICE_INCOMPLETE")] == ["passed"]
    assert any("art. 16 ter" in l for l in res.limitations)
    _, bad = run(tmp_path / "b", "M08", {}, ev(period="", rights_channel=None))
    c = by(bad, "M08.BIOMETRIC_NOTICE_INCOMPLETE")[0]
    assert c.status.value == "review_required" and "período de uso" in c.observed and "forma de ejercer derechos" in c.observed


def test_M10_PROVIDER_CONTRACT_METADATA_INCOMPLETE_defective_and_correct(tmp_path):
    contract = dict(object="hosting", duration="2 años", purpose="alojar", data_types=["contacto"], data_subject_categories=["clientes"], rights_obligations="anexo B")
    mk = lambda **kw: {"M10": {"approved": [dest(role="processor", **kw)]}}
    res, ok = run(tmp_path / "a", "M10", mk(contract=contract))
    assert [c.status.value for c in by(ok, "M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE")] == ["passed"]
    assert any("art. 15 bis" in l for l in res.limitations)
    _, bad = run(tmp_path / "b", "M10", mk(contract={**contract, "duration": "", "data_types": []}))
    c = by(bad, "M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE")[0]
    assert c.status.value == "review_required" and "duración" in c.observed and "tipo de datos" in c.observed
    _, delegated = run(tmp_path / "c", "M10", mk(contract=contract, subprocessors=[{"name": "cdn", "region": "cl"}]))
    assert "autorización específica y escrita" in by(delegated, "M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE")[0].observed
    _, auth = run(tmp_path / "d", "M10", mk(contract={**contract, "subprocessor_authorization": "DOC-3"}, subprocessors=[{"name": "cdn", "region": "cl"}]))
    assert [c.status.value for c in by(auth, "M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE")] == ["passed"]
    _, notproc = run(tmp_path / "e", "M10", {"M10": {"approved": [dest()]}})  # sin role=processor no se evalúa
    assert not by(notproc, "M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE")
    _, nocontract = run(tmp_path / "f", "M10", mk())
    assert by(nocontract, "M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE")[0].status.value == "review_required"


def test_M12_AUTOMATED_DECISION_SAFEGUARDS_MISSING_defective_and_correct(tmp_path):
    full = dict(explanation_channel="/explicacion", human_intervention="comité", viewpoint_channel="/punto-de-vista", review_request_channel="/revision")
    ev = lambda **o: case("m12-cases.json", "M12", "automated_decision", **{**full, **o})
    res, ok = run(tmp_path / "a", "M12", {}, ev())
    assert [c.status.value for c in by(ok, "M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING")] == ["passed"]
    assert any("art. 8° bis" in l for l in res.limitations)
    _, bad = run(tmp_path / "b", "M12", {}, ev(human_intervention="", review_request_channel=None))
    c = by(bad, "M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING")[0]
    assert c.status.value == "review_required" and "intervención humana" in c.observed and "solicitud de revisión" in c.observed


def test_M07_DEADLINE_CAUSE_ACTOR_MISSING_defective_and_correct(tmp_path):
    base = dict(received_at="2026-03-02", computed_due="2026-04-01")
    ref = {"M07": {"deadline_rule": {"amount": 30, "unit": "calendar_days", "extension": {"amount": 30, "unit": "calendar_days"}}, "authorized_actor_roles": ["dpo"]}}
    ev = lambda **o: case("rights-cases.json", "M07", "deadline", **{**base, **o})
    _, none = run(tmp_path / "a", "M07", ref, ev(suspended=True))
    assert [c.status.value for c in by(none, "M07.DEADLINE_CAUSE_ACTOR_MISSING")] == ["review_required"]
    _, wrong = run(tmp_path / "b", "M07", ref, ev(suspended=True, cause="complejidad", actor_role="soporte"))
    assert [c.status.value for c in by(wrong, "M07.DEADLINE_CAUSE_ACTOR_MISSING")] == ["failed"]
    res, ok = run(tmp_path / "c", "M07", ref, ev(suspended=True, cause="complejidad", actor_role="dpo"))
    assert [c.status.value for c in by(ok, "M07.DEADLINE_CAUSE_ACTOR_MISSING")] == ["passed"]
    assert any("extensión propuesta" in l for l in res.limitations)
    _, plain = run(tmp_path / "d", "M07", ref, ev())  # sin suspensión, ampliación ni rechazo: no aplica
    assert not by(plain, "M07.DEADLINE_CAUSE_ACTOR_MISSING")
    _, nolist = run(tmp_path / "e", "M07", {"M07": {"deadline_rule": ref["M07"]["deadline_rule"]}}, ev(rejected=True, cause="improcedente", actor_role="cualquiera"))
    # F06.I03 exige actor autorizado según el operador: sin `authorized_actor_roles` no puede afirmarse (antes `passed`, falso favorable corregido)
    assert [c.status.value for c in by(nolist, "M07.DEADLINE_CAUSE_ACTOR_MISSING")] == ["review_required"]


def test_M11_EMBEDDED_SECRET_detects_quoted_keys_in_json_and_php_arrays(tmp_path):
    defective = {"config/services.php": "<?php\nreturn ['mailer' => ['api_key' => 'sk_live_51H8abcdefghijklmnopqrstuv']];\n",
                 "cfg.json": '{"token": "abcdef123456abcdef"}\n', "lib/conf.rb": "SETTINGS = { :password => 'S3cr3t-value-123' }\n"}
    _, bad = run_with_app(tmp_path / "a", "M11", defective)
    hits = by(bad, "M11.EMBEDDED_SECRET")
    assert len(hits) == 3 and all(c.status.value != "passed" for c in hits)  # candidatos con localizador; el valor va redactado
    assert "sk_live" not in "".join(c.observed for c in hits)
    ui = {"lib/errors.dart": "String msg(String k) => switch (k) {\n  'password' => 'Contraseña inválida.',\n  'token' => 'La sesión expiró, vuelve a iniciar.',\n  'secret' => 'Contraseña',\n};\n"}
    _, msgs = run_with_app(tmp_path / "c", "M11", ui)  # mensajes de interfaz con espacios no son secretos
    assert not [c for c in by(msgs, "M11.EMBEDDED_SECRET") if c.status.value != "passed"]
    correct = {"config/services.php": "<?php\nreturn ['mailer' => ['api_key' => env('MAILER_KEY')]];\n", "cfg.json": '{"token": "${TOKEN}"}\n', "lib/conf.rb": "SETTINGS = { :password => ENV['DB_PASSWORD'] }\n"}
    _, ok = run_with_app(tmp_path / "b", "M11", correct)
    assert not [c for c in by(ok, "M11.EMBEDDED_SECRET") if c.status.value != "passed"]


def run_with_app(tmp, check, app):
    p, r = make_target(tmp, app=app, reference={check: {}}, evidence={"x.txt": "x"})
    res, cases, _ = run_check(p, r, check, CAT)
    return res, cases
