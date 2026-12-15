"""Entrada ausente: sin evidencia ni referencia ninguna regla dinámica aprueba y el check nunca da pass."""
from pathlib import Path

import pytest

from helpers import make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import CaseStatus, TechnicalResult as R
from verificador_mcp.registry import implemented_checks, load_all
from verificador_mcp.runner import run_check

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
load_all()


@pytest.mark.parametrize("check_id", sorted(implemented_checks()))
def test_empty_target_never_passes_and_dynamic_rules_never_pass(tmp_path, check_id):
    p, r = make_target(tmp_path)
    res, cases, _ = run_check(p, r, check_id, CAT)
    assert res.technical_result is not R.pass_
    dynamic = {x.rule_id for x in implemented_checks()[check_id].rules if x.probe_id}
    assert not [c for c in cases if c.rule_id in dynamic and c.status is CaseStatus.passed]
    assert res.coverage.passed == sum(1 for c in cases if c.status is CaseStatus.passed)
