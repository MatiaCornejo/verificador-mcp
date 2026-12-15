"""Validación de cada módulo contra el SPEC: cada escenario fija lo que la herramienta hace hoy."""
import importlib
import shutil
from pathlib import Path

import pytest

from framework import MIN_E, describe, execute, metrics, mismatches, validate_registry

HERE = Path(__file__).parent
MODULES = [importlib.import_module(p.stem) for p in sorted(HERE.glob("scenarios_m*.py"))]
CASES = [(m, s) for m in MODULES for s in m.SCENARIOS]


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.CHECK)
def test_registry_is_consistent(mod):
    assert validate_registry(mod.SCENARIOS, mod.REQUIREMENTS) == []


_OUT: dict = {}


def run(mod, s):
    """Ejecuta un escenario una sola vez por sesión (lo reutilizan el test del escenario y el semáforo de cobertura)."""
    if s.sid not in _OUT:
        _OUT[s.sid] = execute(s, mod.CHECK)
    return _OUT[s.sid]


@pytest.mark.parametrize("mod,s", CASES, ids=lambda x: x.sid if hasattr(x, "sid") else x.CHECK)
def test_scenario(mod, s, request):
    missing = [x for x in s.requires if not shutil.which(x)]
    if missing:
        pytest.skip(f"requiere {missing}")
    out = run(mod, s)
    bad = mismatches(s, out)
    for rid, status in s.expect_cases:
        request.node.user_properties.append(("rule_assertion", f"{s.sid}|{rid}|{status}"))
    assert bad == [], f"{s.sid} {s.title}: cambió el comportamiento ({bad}); observado: {describe(out)}"


@pytest.mark.parametrize("mod", MODULES, ids=lambda m: m.CHECK)
def test_cobertura_minima(mod):
    """Semáforo de la meta: cada módulo cubre al menos MIN_E % de las exigencias de su sección del SPEC."""
    from verificador_mcp.registry import get_check

    if any(s.requires and not all(shutil.which(x) for x in s.requires) for s in mod.SCENARIOS):
        pytest.skip("faltan ejecutables para algunos escenarios")
    out = {s.sid: run(mod, s) for s in mod.SCENARIOS}
    m = metrics(get_check(mod.CHECK).rules, mod.SCENARIOS, mod.REQUIREMENTS, out)
    assert m["e_pct"] >= MIN_E, f"{mod.CHECK}: E% = {m['e_pct']:.0f}% < {MIN_E}%"
