import hashlib
import json
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

from helpers import envelope, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.checks import m03_test_data
from verificador_mcp.config import load_profile
from verificador_mcp.contracts import CheckRequest
from verificador_mcp.control_map import CONTROL_RULES
from verificador_mcp.point_map import point_rules
from verificador_mcp.project import inspect_project
from verificador_mcp.registry import implemented_checks
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs/CATALOGO_VALIDACIONES_MCP.json")


@pytest.fixture
def demo(tmp_path):
    shutil.copytree(ROOT / "examples/demo", tmp_path / "demo")
    profile = load_profile(tmp_path / "demo/target.toml")
    request = CheckRequest(target_id="demo", scope_id="qa", reference_set_id="demo", evidence_set_id="qa")
    return profile, request


def statuses(target, rule):
    profile, request = target
    _, cases, _ = run_check(profile, request, rule.split(".")[0], CAT)
    return {case.status.value for case in cases if case.rule_id == rule}


def test_restricted_project(demo):
    profile, request = demo
    profile = profile.model_copy(update={"allowed_checks": ["M07", "M08", "M12"]})
    result = inspect_project(profile, request, CAT)
    assert set(result.modules) == set(implemented_checks())
    assert set(result.reports) == {"M07", "M08", "M12"}
    assert result.modules["M01"] == "not_authorized"
    assert "M01:NOT_AUTHORIZED" in result.blockers
    assert result.decision == "blocked"


@pytest.mark.parametrize("module,filename,case,rule", [
    ("M07", "rights-cases.json", {"kind": "delivery", "observations": {
        "contains_foreign_subject_data": True, "authenticated": True}}, "M07.THIRD_PARTY_DATA_EXPOSED"),
    ("M08", "consent-cases.json", {"kind": "deferred_job", "observations": {
        "units_processed_after": 1}}, "M08.DEFERRED_REVALIDATION"),
    ("M12", "assessments.json", {}, "M12.REQUIRED_ASSESSMENT_MISSING"),
])
def test_project_includes_adverse_cases(demo, module, filename, case, rule):
    profile, request = demo
    data = envelope(module, [{"case_id": "probe", **case}], revision="qa-1", scope="qa")
    if module == "M12":
        reference = profile.reference_root / "demo.json"
        config = json.loads(reference.read_bytes())
        config[module] = {"assumptions": [{"assumption_id": "required", "applicability": "required"}]}
        reference.write_text(json.dumps(config), encoding="utf8")
        data = {"artifact_revision": "qa-1", "scope_id": "qa", "assessments": []}
    (profile.evidence_input_root / "qa" / filename).write_text(json.dumps(data), encoding="utf8")
    result = inspect_project(profile, request, CAT)
    assert any(row.rule_id == rule and row.status in {"failed", "review_required"} for row in result.findings)
    assert result.decision == "blocked" and not result.automatic_closure


@pytest.mark.parametrize("body,expected", [
    ("logger.info(customer.email)", "review_required"),
    ("contact = customer.email\n    logger.info(contact)", "review_required"),
    ("logger.info(get_value(customer))", "review_required"),
    ("email = 1\n    logger.info(email)", "passed"),
    ("logger.info(1)", "passed"),
    ("email = 1\n    if customer:\n        email = customer.email\n    logger.info(email)", "review_required"),
])
def test_log_evidence(demo, body, expected):
    profile, _ = demo
    (profile.repository_root / "profile.py").write_text(
        "import logging\nlogger=logging.getLogger(__name__)\ndef get_value(obj):\n    return obj.email\n"
        "def record_activity(customer):\n    " + body + "\n", encoding="utf8")
    assert statuses(demo, "M02.PERSONAL_DATA_IN_LOG_CALL") == {expected}


@pytest.mark.parametrize("offset", [0, 1048572, 1048576])
def test_identifier_beyond_old_sample(tmp_path, offset):
    data = b"0,0\n" * (offset // 4) + b"12.345.678-5\n"
    assert dataset_status(tmp_path, data) == {"review_required"}


def dataset_status(tmp_path, data):
    record = {"dataset_id": "syn", "provenance": "synthetic", "sha256": hashlib.sha256(data).hexdigest()}
    target = make_target(tmp_path, reference={"M03": {"datasets": [{"dataset_id": "syn", "path": "syn.csv"}]}},
                         evidence={"syn.csv": data, "provenance.json": [record]})
    return statuses(target, "M03.IDENTIFIERS_IN_SYNTHETIC")


@pytest.mark.parametrize("data", [b"0,0\n" * 10, b"\xff", b""])
def test_incomplete_dataset(tmp_path, monkeypatch, data):
    monkeypatch.setattr(m03_test_data, "SAMPLE_BYTES", 16)
    assert dataset_status(tmp_path, data) == {"inconclusive"}


@pytest.mark.parametrize("policy", [{}, {"require_suppression_before_open": True}, {"require_suppression_before_open": False}])
@pytest.mark.parametrize("order,expected", [(False, "failed"), (True, "passed"), (None, "inconclusive")])
def test_restore_observed_order(tmp_path, policy, order, expected):
    observed = {"deleted_markers_served": [], "duration_s": 1, "duration_origin": "reported"}
    if order is not None:
        observed["suppressions_applied_before_open"] = order
    case = {"case_id": "restore", "kind": "restore_test", "observations": observed}
    target = make_target(tmp_path, reference={"M06": {"policy": {**policy, "rto_s": 10}}},
                         evidence={"backup-cases.json": envelope("M06", [case])})
    assert statuses(target, "M06.DELETED_DATA_RESTORED") == {expected}


@pytest.mark.parametrize("relation,remaining,expected", [
    ("REFERENCES customers(id) ON DELETE SET NULL", 1, "review_required"),
    ("REFERENCES customers(id) ON DELETE CASCADE", 0, "passed"),
    ("", 1, "inconclusive"),
])
def test_sql_effects(demo, relation, remaining, expected):
    schema = ("CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT);"
              f"CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, customer_id INTEGER {relation}, email TEXT);")
    (demo[0].repository_root / "001.sql").write_text(schema, encoding="utf8")
    connection = sqlite3.connect(":memory:")
    try:
        connection.executescript("PRAGMA foreign_keys=ON;" + schema)
        for subject in (1, 2):
            address = f"user{subject}@example.test"
            connection.execute("INSERT INTO customers VALUES (?, ?)", (subject, address))
            connection.execute("INSERT INTO subscriptions VALUES (?, ?, ?)", (subject, subject, address))
        connection.execute("DELETE FROM customers WHERE id=1")
        assert connection.execute("SELECT count(*) FROM subscriptions WHERE id=1").fetchone()[0] == remaining
        assert connection.execute("SELECT customer_id FROM subscriptions WHERE id=2").fetchone() == (2,)
    finally:
        connection.close()
    observed = statuses(demo, "M09.ERASURE_ORPHAN_RISK")
    assert expected in observed
    if not relation:
        assert "passed" not in observed


# Cierre v1.0 (fase 2, aprobada): una matriz vacía o ambigua sigue `inconclusive`; un caso con una dimensión distinta
# de la combinación es un candidato a decisión del operador y pasa a `review_required`. En ningún caso `passed`.
@pytest.mark.parametrize("matrix,expected", [([], "inconclusive"), ([{}], "inconclusive"), ([{"matrix_id": "one"}] * 2, "inconclusive"),
                                             ([{"matrix_id": "one", "surface": "worker"}], "review_required")])
def test_matrix_requires_specific_match(tmp_path, matrix, expected):
    case = {"case_id": "one", "matrix_id": "one", "kind": "positive_control", "status_code": 200,
            "surface": "api", "own_data_returned": True}
    target = make_target(tmp_path, reference={"M05": {"matrix": matrix}},
                         evidence={"authz-cases.json": envelope("M05", [case])})
    assert statuses(target, "M05.MATRIX_NOT_COVERED") == {expected}


@pytest.mark.parametrize("observation,expected", [
    ({}, "inconclusive"), ({"units_processed_after": -1}, "inconclusive"),
    ({"job_continued": False}, "passed"), ({"job_continued": False, "units_processed_after": 1}, "failed"),
])
def test_deferred_effect(tmp_path, observation, expected):
    case = {"case_id": "job", "kind": "deferred_job", "observations": observation}
    target = make_target(tmp_path, evidence={"consent-cases.json": envelope("M08", [case])})
    assert statuses(target, "M08.DEFERRED_REVALIDATION") == {expected}


@pytest.mark.parametrize("version,expected", [("v1", "failed"), (None, "inconclusive"), ("v2", "passed")])
def test_assessment_version(tmp_path, version, expected):
    assumption = {"assumption_id": "item", "scope": "crm", "applicability": "required", "purpose_version": "v2"}
    assessment = {"assumption_id": "item", "assessment_id": "doc", "scope": "crm", "purpose_version": version}
    target = make_target(tmp_path, reference={"M12": {"assumptions": [assumption]}},
                         evidence={"assessments.json": {"assessments": [assessment]}})
    assert statuses(target, "M12.ASSESSMENT_SCOPE_MISMATCH") == {expected}


@pytest.mark.skipif(not hasattr(Path, "is_junction") or sys.platform != "win32",
                    reason="requiere junction de Windows")
def test_windows_junction_scope(tmp_path):
    import _winapi
    from verificador_mcp.config import ScopeError, resolve_in_scope

    outside = tmp_path / "outside"
    root = tmp_path / "root"
    outside.mkdir()
    root.mkdir()
    (outside / "sample.txt").write_text("synthetic")
    link = root / "link"
    _winapi.CreateJunction(str(outside), str(link))
    assert link.is_junction()
    assert (link / "sample.txt").resolve() == outside / "sample.txt"
    with pytest.raises(ScopeError):
        resolve_in_scope(root, "link/sample.txt")


def test_missing_check_is_visible(demo, monkeypatch):
    profile, request = demo
    available = implemented_checks()
    del available["M12"]
    monkeypatch.setattr("verificador_mcp.project.implemented_checks", lambda: available)
    result = inspect_project(profile, request, CAT)
    assert result.modules["M12"] == "unsupported"
    assert "M12:NOT_IMPLEMENTED" in result.blockers
    assert result.decision == "blocked"


@pytest.mark.parametrize("category,expected", [("health", "passed"), ("other", "failed"), (None, "inconclusive")])
def test_assessment_category(tmp_path, category, expected):
    assumption = {"assumption_id": "item", "scope": "crm", "applicability": "required", "category": "health"}
    assessment = {"assumption_id": "item", "assessment_id": "doc", "scope": "crm", "category": category}
    target = make_target(tmp_path, reference={"M12": {"assumptions": [assumption]}},
                         evidence={"assessments.json": {"assessments": [assessment]}})
    assert statuses(target, "M12.ASSESSMENT_SCOPE_MISMATCH") == {expected}


@pytest.mark.parametrize("version,expected", [("v2", "passed"), ("v1", "failed"), (None, "inconclusive")])
def test_decision_version(tmp_path, version, expected):
    treatment = {"treatment_id": "test", "purpose_id": "use", "purpose_version": "v2", "application": "app",
                 "scope": "crm", "decision_required": True, "legal_basis_ref": "base"}
    decision = {"decision_id": "decision", "treatment_id": "test", "scope": "crm", "application": "app",
                "purpose_id": "use", "purpose_version": version}
    target = make_target(tmp_path, reference={"M08": {"treatments": [treatment]}},
                         evidence={"decisions.json": [decision]})
    assert statuses(target, "M08.DECISION_SCOPE_MISMATCH") == {expected}


def test_no_orphan_rules():
    rules = {rule.rule_id for check in implemented_checks().values() for rule in check.rules}
    mapped = set().union(*CONTROL_RULES.values(), *(point_rules(point)[1] for point in CAT.points))
    assert mapped == rules
