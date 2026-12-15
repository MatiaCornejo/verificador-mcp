"""Extremo a extremo con fixtures: bundle correcto => pass; defectuoso => fallos esperados; transporte stdio real."""
import asyncio
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import make_examples as ME  # noqa: E402


@pytest.fixture(scope="module")
def bundles(tmp_path_factory):
    root = tmp_path_factory.mktemp("ex")
    return {n: ME.build(n, p, root) for n, p in (("good", ME.good_parts()), ("bad", ME.bad_parts()))}


def test_good_bundle_passes_all_twelve_checks_and_card(bundles):
    res = ME.run_all(bundles["good"])
    for cid in ME.TOOL_BY_CHECK:
        assert res[cid][0] == "pass", (cid, res[cid])
    assert res["F02.P02"][0] == "pass"
    assert res["TR05"][0] == "review_required"  # familia sin requisito atómico seleccionado: nunca "cumple"


def test_bad_bundle_detects_planted_defects(bundles):
    res = ME.run_all(bundles["bad"])
    assert res["M01"][0] == "review_required"
    for cid in ("M02", "M03", "M04", "M05", "M07", "M08", "M09", "M10", "M11", "M12"):  # M08: el evento antiguo reactiva el consentimiento
        assert res[cid][0] == "fail", (cid, res[cid])
    assert res["F02.P02"][0] == "fail"
    assert res["M06"][0] == "pass"  # no se tocó: no debe cambiar de resultado (T19)
    assert res["C10"][0] == "fail" and res["C19"][0] == "fail"


def test_good_bundle_controls_and_surfaces(bundles):
    res = ME.run_all(bundles["good"])
    assert res["C10"][0] == "pass" and res["C19"][0] == "pass"
    assert res["C05"][0] == "pass"  # reglas condicionales sin material no cuentan (se listan en optional_rules_without_material)
    s = res["SURFACES"]
    assert s[0] == "inconclusive" and s[1] == 2 and s[4] == 16  # dos vínculos explícitos entre 18 superficies


def test_stdio_transport_with_real_subprocess(bundles):
    params = StdioServerParameters(command="/usr/local/bin/verificador-mcp", env={"PYTHONPATH": str(Path(__file__).resolve().parents[2]/"src")}, args=["--profile", str(bundles["good"])])

    async def go():
        async with Client(params) as c:
            tools = (await c.list_tools()).tools
            r = await c.call_tool("validate_password_storage", {"target_id": "aplicacion-ejemplo", "scope_id": "scope1",
                                                                 "reference_set_id": "controles-v1", "evidence_set_id": "ens-release-12"})
            return {t.name for t in tools}, r.structured_content

    names, out = asyncio.run(go())
    assert len(names) == 22 and out["check_id"] == "M04" and out["technical_result"] == "pass"
