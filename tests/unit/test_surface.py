from pathlib import Path

from helpers import envelope, make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import SurfaceRequest
from verificador_mcp.surface import run_surface_coverage

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
EFF0 = {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}


def surf(tmp, cases, platforms=None):
    p, r = make_target(tmp, reference={"M05": {"field_allowlist": {}}}, evidence={"authz-cases.json": envelope("M05", cases)})
    p.surface_assertions = {sid: {"isolation": {"M05.CROSS_SUBJECT_ACCESS": ["a"]}} for sid in ("API02","WEB02")}
    return run_surface_coverage(p, SurfaceRequest(**{**r.model_dump(), "platforms": platforms}), CAT)


def by_id(res, sid):
    return next(s for s in res["surfaces"] if s["surface_id"] == sid)


def test_api_case_counts_for_api_but_never_for_native_surfaces(tmp_path):
    res = surf(tmp_path, [{"case_id": "a", "surface": "api", "kind": "cross_subject", "status_code": 403, "effects": EFF0}])
    assert by_id(res, "API02")["cases_executed"] >= 1 and by_id(res, "API02")["technical_result"] == "inconclusive"
    for s in res["surfaces"]:
        if s["platform"] in ("mobile", "desktop"):
            assert s["cases_executed"] == 0 and s["technical_result"] == "inconclusive"
    assert res["technical_result"] != "pass" and res["legal_conclusion"] == "not_determined"


def test_case_without_declared_surface_counts_for_no_surface(tmp_path):
    res = surf(tmp_path, [{"case_id": "a", "kind": "cross_subject", "status_code": 403, "effects": EFF0}])
    assert all(s["cases_executed"] == 0 for s in res["surfaces"])


def test_failing_case_on_a_surface_fails_only_that_platform(tmp_path):
    res = surf(tmp_path, [{"case_id": "a", "surface": "web", "kind": "cross_subject", "status_code": 200, "effects": EFF0}])
    assert by_id(res, "WEB02")["technical_result"] == "fail" and by_id(res, "API02")["cases_executed"] == 0
