"""Lectores de exportaciones y criterios de PII del operador (reference.PII) en M01, M02, M03 y M04."""
import json
from pathlib import Path

import pytest

from helpers import make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import TechnicalResult as R
from verificador_mcp.inputs import build_template, validate_input_doc
from verificador_mcp.readers import pii
from verificador_mcp.readers.records import SCHEMA_ONLY, FormatError, flatten, records
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
ORG = json.loads((ROOT / "templates" / "org-baseline.json").read_text(encoding="utf-8"))
PII = ORG["PII"]
BASELINE = ORG["M04"]["baseline"]
GOOD_HASH = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
WEAK_ARGON = "$argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"
RUT_OK = "11.111.111-1"
RUT_BAD = "11.111.111-9"


def run(check, tmp, **kw):
    p, r = make_target(tmp, **kw)
    res, cases, _ = run_check(p, r, check, CAT)
    return res, cases


def of(cases, rule_id):
    return [c for c in cases if c.rule_id == rule_id]


# --- lector de exportaciones --------------------------------------------------
def test_records_csv_json_jsonl_sql_with_locators():
    assert [r.locator for r in records("a.csv", b"user,password\nu1,x\nu2,y\n")] == ["a.csv:fila 2", "a.csv:fila 3"]
    assert next(records("a.jsonl", b'{"password": "x"}\n')).locator == "a.jsonl:línea 1"
    assert next(records("a.json", b'{"rows": [{"password": "x"}]}')).locator == "a.json[0]"
    sql = b"INSERT INTO users (id, password) VALUES (1, 'a''b'), (2, NULL);\n"
    rows = list(records("d.sql", sql))
    assert rows[0].fields == {"id": "1", "password": "a'b"} and rows[1].fields["password"] is None
    assert rows[0].table == "users" and rows[1].locator == "d.sql:users#2"


def test_records_sql_schema_columns_have_no_value():
    sql = b"CREATE TABLE u (id int, password_hash text, PRIMARY KEY (id));\n"
    (rec,) = records("s.sql", sql, schema_candidate=lambda n: "password" in n)
    assert rec.fields == {"password_hash": SCHEMA_ONLY}


@pytest.mark.parametrize("name,data", [("a.bson", b""), ("a.csv", b"\xff\xfe\x00"), ("a.json", b"{"), ("a.jsonl", b"[1]\n"), ("a.sql", b"INSERT INTO t (a) VALUES ('x")])
def test_records_rejects_unsupported_or_malformed(name, data):
    with pytest.raises(FormatError):
        list(records(name, data))


def test_flatten_nested_fields():
    assert dict(flatten({"a": {"b": 1}, "c": [{"d": 2}]})) == {"a.b": 1, "c[].d": 2}


# --- motor de PII --------------------------------------------------------------
def test_pii_registry_from_org_baseline_is_valid_and_never_returns_values():
    reg = pii.load_registry(PII)
    assert reg.patterns and reg.keywords and not reg.problems
    hits = pii.detect(f"rut {RUT_OK} y {RUT_BAD}", reg)
    assert [(h.pii_type, h.validated) for h in hits] == [("RUT_CL", True)]
    assert not hasattr(hits[0], "value")
    assert pii.keyword_for("Dirección", reg).pii_type == "ADDRESS"


def test_pii_registry_discards_invalid_entries_and_reports_them():
    reg = pii.load_registry({"patterns": {"X": {"regex": "("}, "Y": {"regex": "a", "validator": "nope"}, "Z": {"regex": "z"}}})
    assert [p.pii_type for p in reg.patterns] == ["Z"] and len(reg.problems) == 2


def test_pii_allowlist_discards_known_false_positive():
    reg = pii.load_registry(PII)
    assert not pii.detect("host 192.168.1.10", reg) and pii.detect("ip 8.8.8.8", reg)


# --- M04.* en exportaciones -------------------------------------------------------
def m04(tmp, rows, name="cuentas.csv", **export):
    return run("M04", tmp, reference={"M04": {"baseline": BASELINE, "exports": [{"export_id": "e1", "path": name, **export}]}}, evidence={name: rows})


def test_m04_export_fast_hash_plaintext_and_weak_params(tmp_path):
    csv = f"user,password\nu1,{MD5}\nu2,hunter2\nu3,\"{WEAK_ARGON}\"\n"
    res, cases = m04(tmp_path, csv)
    assert res.technical_result is R.fail
    assert of(cases, "M04.FAST_HASH")[0].status.value == "failed"
    assert of(cases, "M04.PLAINTEXT_PASSWORD")[0].status.value == "review_required"
    assert any(c.status.value == "failed" for c in of(cases, "M04.PARAMETERS_BELOW_BASELINE"))
    assert "hunter2" not in json.dumps([c.model_dump(mode="json") for c in cases])  # nunca el valor


def test_m04_export_good_kdf_passes_and_keeps_locators(tmp_path):
    res, cases = m04(tmp_path, f"user,password_hash\nu1,\"{GOOD_HASH}\"\nu2,\"{GOOD_HASH}\"\n")
    assert res.technical_result is R.pass_
    params = of(cases, "M04.PARAMETERS_BELOW_BASELINE")
    assert params and all(c.status.value == "passed" and "cuentas.csv:fila 2" in " ".join(c.evidence_ids) for c in params)


def test_m04_export_without_baseline_is_inconclusive_not_pass(tmp_path):
    res, _ = run("M04", tmp_path, reference={"M04": {"exports": [{"export_id": "e1", "path": "c.csv"}]}}, evidence={"c.csv": f"user,password\nu1,\"{GOOD_HASH}\"\n"})
    assert res.technical_result is not R.pass_


def test_m04_export_missing_unreadable_or_without_credential_fields_is_inconclusive(tmp_path):
    ref = {"M04": {"baseline": BASELINE, "exports": [{"export_id": "e1", "path": "falta.csv"}]}}
    _, cases = run("M04", tmp_path / "a", reference=ref, evidence={"otro.txt": ""})
    assert of(cases, "M04.UNKNOWN_CREDENTIAL_FORMAT")[0].status.value == "inconclusive"
    _, cases = m04(tmp_path / "b", "{", name="x.json")
    assert of(cases, "M04.UNKNOWN_CREDENTIAL_FORMAT")[0].status.value == "inconclusive"
    _, cases = m04(tmp_path / "c", "id,name\n1,ana\n")
    assert "ningún campo de credencial" in of(cases, "M04.UNKNOWN_CREDENTIAL_FORMAT")[0].observed


def test_m04_export_explicit_fields_json_and_sql_schema(tmp_path):
    doc = {"rows": [{"auth": {"secretkey": MD5}, "password": "no-se-lee"}]}
    _, cases = m04(tmp_path / "a", json.dumps(doc), name="c.json", fields=["auth.secretkey"])
    assert of(cases, "M04.FAST_HASH")[0].status.value == "failed"
    assert all(c.status.value == "passed" for c in of(cases, "M04.PLAINTEXT_PASSWORD"))  # `password` no está en fields: no se lee
    _, cases = m04(tmp_path / "b", "CREATE TABLE u (id int, password_hash text);\n", name="m.sql")
    assert "esquema sin datos" in of(cases, "M04.UNKNOWN_CREDENTIAL_FORMAT")[0].observed


def test_m04_export_aggregates_one_case_per_verdict(tmp_path):
    rows = "user,password\n" + "".join(f"u{i},{MD5}\n" for i in range(50))
    _, cases = m04(tmp_path, rows)
    (c,) = of(cases, "M04.FAST_HASH")
    assert "50 valor(es)" in c.observed and len(c.evidence_ids) <= 4


# --- M02.PII_IN_LOG ---------------------------------------------------------------
def m02(tmp, log, pii_ref=PII, allowed=False):
    ref = {"M02": {"sinks": [{"sink_id": "app", "path": "app.log", "allowed": allowed}]}}
    if pii_ref is not None:
        ref["PII"] = pii_ref
    return run("M02", tmp, reference=ref, evidence={"app.log": log})


def test_m02_pii_in_log_validated_fails_unvalidated_needs_review(tmp_path):
    res, cases = m02(tmp_path / "a", f"login ok rut={RUT_OK}\nlinea limpia\n")
    (c,) = of(cases, "M02.PII_IN_LOG")
    assert c.status.value == "failed" and "RUT_CL" in c.observed and "app.log:1" in c.evidence_ids and RUT_OK not in c.observed
    _, cases = m02(tmp_path / "b", "contacto +56 9 8765 4321\n")
    assert of(cases, "M02.PII_IN_LOG")[0].status.value == "review_required"


def test_m02_pii_in_log_clean_passes_and_allowed_sink_is_skipped(tmp_path):
    _, cases = m02(tmp_path / "a", f"rut invalido {RUT_BAD}\nnada\n")
    assert of(cases, "M02.PII_IN_LOG")[0].status.value == "passed"
    _, cases = m02(tmp_path / "b", f"rut={RUT_OK}\n", allowed=True)
    assert not of(cases, "M02.PII_IN_LOG")


def test_m02_pii_in_log_without_patterns_is_not_evaluated_and_declared(tmp_path):
    res, cases = m02(tmp_path, f"rut={RUT_OK}\n", pii_ref=None)
    assert not of(cases, "M02.PII_IN_LOG")
    assert any("M02.PII_IN_LOG no evaluada" in lim for lim in res.limitations)


# --- M01.PII_UNCATALOGED ----------------------------------------------------------
INV = [{"component": "db", "operation": "export", "direction": "data", "field_path": "email", "type": "string", "classification": "p", "purpose": "P", "owner": "o"}]


def m01(tmp, data, name="clientes.csv", inventory=INV, pii_ref=PII):
    ref = {"M01": {"inventory": inventory, "data_sources": [{"source_id": "s1", "path": name}]}}
    if pii_ref is not None:
        ref["PII"] = pii_ref
    return run("M01", tmp, reference=ref, evidence={name: data})


def test_m01_pii_uncataloged_field_needs_review_with_locator(tmp_path):
    _, cases = m01(tmp_path, f"email,rut\nana@correo.cl,{RUT_OK}\n")
    cs = of(cases, "M01.PII_UNCATALOGED")
    (bad,) = [c for c in cs if c.status.value == "review_required"]
    assert "rut" in bad.observed and "RUT_CL" in bad.observed and "clientes.csv:fila 2" in bad.evidence_ids
    assert RUT_OK not in bad.observed and "ana@correo.cl" not in bad.observed
    assert "email" not in bad.observed.split("campo ")[1].split(" ")[0]


def test_m01_pii_all_cataloged_passes(tmp_path):
    _, cases = m01(tmp_path, "email\nana@correo.cl\n")
    assert [c.status.value for c in of(cases, "M01.PII_UNCATALOGED")] == ["passed"]


def test_m01_pii_by_field_name_without_value_match(tmp_path):
    _, cases = m01(tmp_path, "diagnostico\nreposo\n")
    assert "SENSITIVE_HEALTH" in of(cases, "M01.PII_UNCATALOGED")[0].observed


def test_m01_pii_without_criteria_or_source_is_inconclusive_never_pass(tmp_path):
    _, cases = m01(tmp_path / "a", "email\nx@y.cl\n", pii_ref=None)
    assert of(cases, "M01.PII_UNCATALOGED")[0].status.value == "inconclusive"
    _, cases = m01(tmp_path / "b", "x", name="falta.csv", inventory=INV)
    ref = {"M01": {"inventory": INV, "data_sources": [{"source_id": "s1", "path": "otro.csv"}]}, "PII": PII}
    _, cases = run("M01", tmp_path / "c", reference=ref, evidence={"z.txt": ""})
    assert of(cases, "M01.PII_UNCATALOGED")[0].status.value == "inconclusive"


# --- M03.IDENTIFIERS_IN_SYNTHETIC con patrones del operador ---------------------------
def m03(tmp, text, pii_ref=PII):
    import hashlib

    prov = {"artifact_revision": "release-12", "scope_id": "scope1",
            "items": [{"dataset_id": "d1", "provenance": "synthetic", "sha256": hashlib.sha256(text.encode()).hexdigest()}]}
    ref = {"M03": {"datasets": [{"dataset_id": "d1", "path": "d1.csv"}]}}
    if pii_ref is not None:
        ref["PII"] = pii_ref
    return run("M03", tmp, reference=ref, evidence={"d1.csv": text, "provenance.json": prov})


def test_m03_synthetic_with_valid_card_needs_review_only_with_operator_patterns(tmp_path):
    card = "id,tarjeta\n1,4111 1111 1111 1111\n"
    _, cases = m03(tmp_path / "a", card)
    assert of(cases, "M03.IDENTIFIERS_IN_SYNTHETIC")[0].status.value == "review_required"
    _, cases = m03(tmp_path / "b", card, pii_ref=None)
    assert of(cases, "M03.IDENTIFIERS_IN_SYNTHETIC")[0].status.value == "passed"  # sin criterio del operador sólo rigen las reglas fijas
    _, cases = m03(tmp_path / "c", "id,nombre\n1,Ana Test\n")
    assert of(cases, "M03.IDENTIFIERS_IN_SYNTHETIC")[0].status.value == "passed"


# --- entradas por nivel ------------------------------------------------------------
def test_org_baseline_pii_section_validates_and_project_cannot_hold_it():
    assert validate_input_doc("organization", ORG)["valid"]
    bad = validate_input_doc("project", {"artifact_revision": "r", "PII": PII})
    assert any(p["path"] == "PII.patterns" and "nivel organization" in p["problem"] for p in bad["problems"])
    assert not validate_input_doc("organization", {"PII": {"patrones": {}}})["valid"]


def test_templates_expose_pii_org_fields_and_project_exports():
    org = build_template("organization")
    assert {f["path"] for f in org["fields"] if f["check"] == "PII"} == {"patterns", "field_keywords", "allowlist"}
    proj = build_template("project")
    assert {"exports", "data_sources"} <= {f["path"] for f in proj["fields"]}
    assert "PII" not in proj["template"]


# --- M01: columnas de SQL de esquema como campos observados ---------------------------
MIG1 = "create table public.profiles (id uuid primary key, email text, tmp text);\n"
MIG2 = "alter table public.profiles add column phone text, drop column tmp;\n"


def sql_inv(*cols):
    return [{"component": "sql", "operation": "public.profiles", "direction": "store", "field_path": c,
             "type": "text", "classification": "personal", "purpose": "P1", "owner": "o"} for c in cols]


def m01_sql(tmp, inventory):
    ref = {"M01": {"inventory": inventory, "data_sources": [{"source_id": "a", "path": "m1.sql"}, {"source_id": "b", "path": "m2.sql"}]}, "PII": PII}
    return run("M01", tmp, reference=ref, evidence={"m1.sql": MIG1, "m2.sql": MIG2})


def test_m01_sql_schema_columns_match_inventory_after_drop(tmp_path):
    res, cases = m01_sql(tmp_path, sql_inv("id", "email", "phone"))
    assert not [c for c in cases if c.rule_id in ("M01.UNCLASSIFIED_FIELD", "M01.FIELD_REMOVED") and c.status.value != "passed"]
    assert any(c.rule_id == "M01.UNCLASSIFIED_FIELD" and c.status.value == "passed" for c in cases)


def test_m01_sql_column_missing_from_inventory_needs_review_with_locator(tmp_path):
    _, cases = m01_sql(tmp_path, sql_inv("id", "email"))
    (bad,) = [c for c in cases if c.rule_id == "M01.UNCLASSIFIED_FIELD" and c.status.value == "review_required"]
    assert "phone" in bad.observed and "m2.sql:public.profiles.phone" in bad.evidence_ids


def test_m01_sql_dropped_column_in_inventory_is_field_removed(tmp_path):
    _, cases = m01_sql(tmp_path, sql_inv("id", "email", "phone", "tmp"))
    assert [c.status.value for c in cases if c.rule_id == "M01.FIELD_REMOVED"] == ["review_required"]


# --- M02: ventana de ingestión -----------------------------------------------------
def test_m02_ingestion_window_ignores_lines_outside_and_keeps_numbers(tmp_path):
    log = ("2026-10-01T10:00:00Z old SYNTH_run1_case1 fuera de ventana\n"
           "2026-10-02T10:00:00Z ok sin canario\n"
           "  traza continuada SYNTH_run1_case1 hereda la decisión anterior (dentro)\n"
           "2026-10-03T10:00:00Z tarde SYNTH_run1_case1 fuera\n")

    def go(tmp, window):
        sink = {"sink_id": "app", "path": "logs/app.log", "allowed": False}
        if window:
            sink["window"] = window
        return run("M02", tmp, reference={"M02": {"canaries": ["SYNTH_run1_case1"], "sinks": [sink]}}, evidence={"logs/app.log": log})
    win = {"from": "2026-10-02T00:00:00Z", "to": "2026-10-02T23:59:59Z"}
    _, cases = go(tmp_path / "a", win)
    leak = [c for c in cases if c.rule_id == "M02.CANARY_LEAK"]
    assert [c.status.value for c in leak] == ["failed"] and "línea 3" in leak[0].observed  # sólo la traza dentro de la ventana
    _, cases = go(tmp_path / "b", {"from": "2026-10-05T00:00:00Z", "to": "2026-10-06T00:00:00Z"})
    assert [c.status.value for c in cases if c.rule_id == "M02.CANARY_LEAK"] == ["inconclusive"]  # ausencia de muestra
    _, cases = go(tmp_path / "c", None)
    assert [c.status.value for c in cases if c.rule_id == "M02.CANARY_LEAK"] == ["failed"]  # sin ventana se lee todo
    _, cases = go(tmp_path / "d", {"from": "no-es-fecha", "to": "2026-10-06T00:00:00Z"})
    assert [c.status.value for c in cases if c.rule_id == "M02.CANARY_LEAK"] == ["inconclusive"]
