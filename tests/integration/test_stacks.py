"""Fase 7: validación multi-proyecto. Pilas sintéticas (una versión correcta y otra defectuosa) evaluadas por M01–M12 con un cliente MCP real.

Cada `tests/fixtures/stacks/<pila>/stack.json` declara la referencia del operador, las reglas que la versión defectuosa debe señalar
(`defects`) y las extensiones de código que el verificador no analiza (`unanalyzed`). Los proyectos reales viven fuera del repositorio.
"""
import asyncio
import json
from pathlib import Path

import pytest
from mcp import Client

from helpers import make_target
from verificador_mcp.registry import TOOL_BY_CHECK
from verificador_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[2]
CAT = ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json"
STACKS = ROOT / "tests" / "fixtures" / "stacks"
CHECKS = [f"M{i:02d}" for i in range(1, 13)]
SEEDED_SECRET = "sk_live_51H8abcdefghijklmnopqrstuv"
CASES = [(s.name, v) for s in sorted(STACKS.iterdir()) if s.is_dir() for v in json.loads((s / "stack.json").read_text())["variants"]]


def files(root: Path) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()} if root.exists() else {}


def run_all(tmp, stack: str, variant: str) -> dict[str, dict]:
    cfg = json.loads((STACKS / stack / "stack.json").read_text())
    profile, req = make_target(tmp, app=files(STACKS / stack / variant / "app"), reference=cfg["reference"],
                               evidence=files(STACKS / stack / variant / "evidence") or {"x.txt": "x"}, platforms=cfg["platforms"])
    srv = create_server(profile, CAT)
    base = {"target_id": req.target_id, "scope_id": req.scope_id, "reference_set_id": req.reference_set_id, "evidence_set_id": req.evidence_set_id}

    async def go():
        async with Client(srv) as c:
            return {chk: (await c.call_tool(TOOL_BY_CHECK[chk], base)).structured_content for chk in CHECKS}
    return asyncio.run(go())


@pytest.fixture(scope="module")
def results(tmp_path_factory):
    return {(s, v): run_all(tmp_path_factory.mktemp(f"{s}-{v}"), s, v) for s, v in CASES}


def flagged(res: dict[str, dict]) -> set[str]:
    return {f["rule_id"] for r in res.values() for f in r["findings"] if f["status"] in ("confirmed_technical_failure", "candidate_requires_review")}


@pytest.mark.parametrize("stack,variant", CASES)
def test_invariants_hold_on_every_stack(results, stack, variant):
    res = results[(stack, variant)]
    assert set(res) == set(CHECKS)
    for chk, r in res.items():
        assert r["legal_conclusion"] == "not_determined" and r["check_id"] == chk
        assert not any("error interno" in l for l in r["limitations"]), (chk, r["limitations"])
        cov = r["coverage"]
        assert cov["planned"] == cov["executed"] + cov["not_executed"]  # los contadores salen de casos reales
        if cov["executed"] == 0:
            assert r["technical_result"] != "pass", chk  # cero casos nunca aprueba
    assert SEEDED_SECRET not in json.dumps(res)  # el valor sembrado no sale en ningún reporte


@pytest.mark.parametrize("stack,variant", CASES)
def test_seeded_defects_are_flagged_only_in_the_defective_version(results, stack, variant):
    cfg = json.loads((STACKS / stack / "stack.json").read_text())
    got = flagged(results[(stack, variant)])
    if variant == "defective":
        assert set(cfg["defects"]) <= got, sorted(set(cfg["defects"]) - got)
    else:
        assert not set(cfg["defects"]) & got, sorted(set(cfg["defects"]) & got)  # la versión correcta no dispara los defectos sembrados


@pytest.mark.parametrize("stack,variant", CASES)
def test_unanalyzed_languages_are_declared_not_passed(results, stack, variant):
    cfg = json.loads((STACKS / stack / "stack.json").read_text())
    for ext in cfg["unanalyzed"]:
        lim = " ".join(results[(stack, variant)]["M05"]["limitations"])
        assert "Código sin paquete de patrones (no analizado)" in lim and ext in lim
        assert not [f for f in results[(stack, variant)]["M05"]["findings"] if f["rule_id"] == "M05.NO_SECURITY_DECLARED"]  # no se inventan rutas de un lenguaje no analizado


def test_a_project_without_openapi_schema_or_recognizable_code_never_passes(results):
    res = results[("bare-project", "correct")]
    assert {r["technical_result"] for r in res.values()} <= {"inconclusive", "unsupported"}
    assert not [f for r in res.values() for f in r["findings"] if f["status"] == "confirmed_technical_failure"]
    assert all(r["coverage"]["passed"] == 0 or r["coverage"]["executed"] > 0 for r in res.values())


def test_every_declared_stack_covers_the_planned_matrix():
    names = {s for s, _ in CASES}
    assert names == {"python-postgres", "node-mysql", "php-laravel-mysql", "go-sqlite", "java-postgres", "kotlin-ktor-postgres", "dotnet-sqlserver", "flutter-mobile", "electron-desktop", "bare-project"}
    assert {"web", "mobile", "desktop"} <= {p for s in names for p in json.loads((STACKS / s / "stack.json").read_text())["platforms"]}
