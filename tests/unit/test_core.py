from pathlib import Path

import pytest
from pydantic import ValidationError

from verificador_mcp.aggregation import aggregate_origin, aggregate_result, compute_coverage, validate_cases
from verificador_mcp.catalog import Catalog
from verificador_mcp.config import ScopeError, load_profile, read_bounded, resolve_in_scope
from verificador_mcp.contracts import (
    CardRequest,
    Case,
    CaseStatus,
    CheckRequest,
    EvidenceOrigin,
    TechnicalResult,
)
from verificador_mcp.redaction import find_kinds, redact
from verificador_mcp.reporting import read_report

ROOT = Path(__file__).resolve().parents[2]
O = EvidenceOrigin.static_inspection


def case(status, cid="c1", reason=None, origin=O):
    return Case(case_id=cid, rule_id="M04.X", status=status, expected="e", origin=origin, reason=reason)


# --- T15 / T18: agregación y contadores -----------------------------------

def test_zero_cases_is_never_pass():
    assert aggregate_result([]) is TechnicalResult.inconclusive
    assert aggregate_result([], unsupported=True) is TechnicalResult.unsupported


def test_all_passed_is_pass():
    assert aggregate_result([case(CaseStatus.passed)]) is TechnicalResult.pass_


def test_priority_fail_over_review_over_inconclusive():
    cs = [case(CaseStatus.passed, "a"), case(CaseStatus.inconclusive, "b"), case(CaseStatus.review_required, "c")]
    assert aggregate_result(cs) is TechnicalResult.review_required
    assert aggregate_result(cs + [case(CaseStatus.failed, "d")]) is TechnicalResult.fail


def test_not_executed_blocks_pass():
    cs = [case(CaseStatus.passed, "a"), case(CaseStatus.not_executed, "b", reason="sin adaptador")]
    assert aggregate_result(cs) is TechnicalResult.inconclusive


def test_coverage_counts_come_from_cases_T18():
    cs = [
        case(CaseStatus.passed, "a"),
        case(CaseStatus.failed, "b"),
        case(CaseStatus.review_required, "c"),
        case(CaseStatus.inconclusive, "d"),
        case(CaseStatus.not_executed, "e", reason="x"),
    ]
    cov = compute_coverage(cs)
    assert (cov.planned, cov.executed, cov.not_executed) == (5, 4, 1)
    assert cov.planned == cov.executed + cov.not_executed
    assert cov.executed == cov.passed + cov.failed + cov.review_required + cov.inconclusive


def test_not_executed_requires_reason():
    assert validate_cases([case(CaseStatus.not_executed)]) is not None
    assert validate_cases([case(CaseStatus.not_executed, reason="x")]) is None


def test_origin_mixed():
    cs = [case(CaseStatus.passed, "a"), case(CaseStatus.passed, "b", origin=EvidenceOrigin.provided_report)]
    assert aggregate_origin(cs) is EvidenceOrigin.mixed


# --- T02: contratos y confinamiento ---------------------------------------

def base_req(**kw):
    d = dict(target_id="t", scope_id="s", reference_set_id="r")
    d.update(kw)
    return d


def test_extra_fields_rejected():
    for extra in ("command", "approved_by", "sql", "secret"):
        with pytest.raises(ValidationError):
            CheckRequest(**base_req(**{extra: "x"}))


def test_isolated_test_requires_profile():
    with pytest.raises(ValidationError):
        CheckRequest(**base_req(mode="isolated_test"))
    CheckRequest(**base_req(mode="isolated_test", test_profile_id="p1"))


def test_card_id_validated():
    with pytest.raises(ValidationError):
        CardRequest(**base_req(card_id="F11"))
    CardRequest(**base_req(card_id="F10"))


def test_path_traversal_and_absolute_rejected(tmp_path):
    (tmp_path / "ok.json").write_text("{}")
    assert resolve_in_scope(tmp_path, "ok.json").name == "ok.json"
    with pytest.raises(ScopeError):
        resolve_in_scope(tmp_path, "../etc/passwd")
    with pytest.raises(ScopeError):
        resolve_in_scope(tmp_path, "/etc/passwd")


def test_symlink_escape_rejected(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "s.txt").write_text("x")
    root = tmp_path / "root"
    root.mkdir()
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows sin privilegio de creación de enlace simbólico")
        raise
    with pytest.raises(ScopeError):
        resolve_in_scope(root, "link/s.txt")


def test_read_bounded(tmp_path):
    f = tmp_path / "big"
    f.write_bytes(b"x" * 10)
    assert read_bounded(f, 10) == b"x" * 10
    with pytest.raises(ScopeError):
        read_bounded(f, 9)


def test_profile_paths_relative_to_file(tmp_path):
    cfg = tmp_path / "sub" / "target.toml"
    cfg.parent.mkdir()
    cfg.write_text(
        'target_id = "t"\nrepository_root = "./app"\nreference_root = "./ref"\n'
        'evidence_input_root = "./ev"\nreports_root = "./out"\n'
    )
    p = load_profile(cfg)
    assert p.repository_root == (cfg.parent / "app").resolve()
    assert p.active_tests_enabled is False


def test_profile_rejects_unknown_check_and_extra(tmp_path):
    cfg = tmp_path / "t.toml"
    cfg.write_text(
        'target_id = "t"\nrepository_root = "."\nreference_root = "."\n'
        'evidence_input_root = "."\nreports_root = "."\nallowed_checks = ["M99"]\n'
    )
    with pytest.raises(ValidationError):
        load_profile(cfg)


def test_read_report_rejects_non_uuid(tmp_path):
    with pytest.raises(ValueError):
        read_report(tmp_path, "../../etc")


# --- redacción ------------------------------------------------------------

def test_redaction_removes_secret_values():
    text = "password=hunter2xyz token: abcd1234 AKIAABCDEFGHIJKLMNOP a@b.cl 12.345.678-5"
    out = redact(text)
    for leaked in ("hunter2xyz", "abcd1234", "AKIAABCDEFGHIJKLMNOP", "a@b.cl", "12.345.678-5"):
        assert leaked not in out
    assert "[REDACTED:" in out
    assert "KV_SECRET" in find_kinds(text)


# --- catálogo -------------------------------------------------------------

def test_catalog_integrity():
    cat = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
    assert cat.integrity_errors() == []
    assert len(cat.points) == 112
    assert cat.validate_point_ids("F02", ["F02.I04", "F01.I01", "F99.X"]) == ["F01.I01", "F99.X"]


# --- revisión posterior: revisión humana y redacción en cases.json ---------------

def test_human_review_pending_for_assisted_methods(tmp_path):
    from helpers import make_target
    from verificador_mcp.runner import run_check
    p, r = make_target(tmp_path, reference={"M01": {}})
    res, _, _ = run_check(p, r, "M01", Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json"))
    assert res.method == "S" and res.human_review_status.value == "pending"


def test_cases_json_is_redacted(tmp_path):
    from helpers import make_target
    from verificador_mcp.contracts import CaseStatus
    from verificador_mcp.reporting import write_report
    from verificador_mcp.contracts import CheckResult, Coverage, EvidenceOrigin, ExecutionStatus, TechnicalResult
    c = Case(case_id="x", rule_id="M04.X", status=CaseStatus.failed, expected="e", observed="token=abcd1234 mail a@b.cl", origin=O)
    res = CheckResult(report_id="e65df0f8-4fd5-44bd-bf45-ffb4c03f6a18", check_id="M04", check_version="1", target_id="t", scope_id="s", method="A+S",
                      execution_status=ExecutionStatus.completed, technical_result=TechnicalResult.fail, reference_set_id="r",
                      coverage=Coverage(), evidence_origin=EvidenceOrigin.static_inspection, started_at="x", completed_at="y")
    out = write_report(tmp_path, res, [c], {})
    raw = (out / "cases.json").read_text()
    assert "abcd1234" not in raw and "a@b.cl" not in raw and "REDACTED" in raw
