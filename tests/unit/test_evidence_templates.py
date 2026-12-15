"""Fase 6: plantillas de evidencia (`get_evidence_template`): solo lectura, nunca producen pass, coinciden con lo que lee cada check."""
import json
import re
from pathlib import Path

import pytest

from helpers import REV, make_target, write
from verificador_mcp.catalog import Catalog
from verificador_mcp.evidence_templates import KINDS, build_evidence_template
from verificador_mcp.registry import implemented_checks
from verificador_mcp.runner import load_reference, run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
CHECKS_SRC = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "src" / "verificador_mcp" / "checks").glob("*.py")}
ALL_SRC = "\n".join(CHECKS_SRC.values())


def defs():
    for check, files in KINDS.items():
        for fname, kinds in files.items():
            for kind, d in kinds.items():
                yield check, fname, kind, d


def test_registry_matches_the_checks_code():
    rules = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    for check, fname, kind, d in defs():
        assert set(d["rules"]) <= rules, (check, kind)
        assert all(r.startswith(check + ".") or r.split(".")[0] in ("M09", "M06", "M07", "M08") for r in d["rules"])
        assert f'"{fname}"' in CHECKS_SRC[next(n for n in CHECKS_SRC if n.startswith(check.lower() + "_"))], (check, fname)
        assert f'"{kind}"' in ALL_SRC, (check, kind)  # el check conoce el kind
        for field in d["fields"]:
            assert re.search(rf"""["']{field}["']""", ALL_SRC), (check, kind, field)  # y lee ese campo


@pytest.mark.parametrize("check", sorted(KINDS))
def test_empty_templates_never_pass_and_are_declared(tmp_path, check):
    p, r = make_target(tmp_path, app={"a.py": "x=1\n"}, reference={check: {}}, evidence={"x.txt": "x"})
    ref, _ = load_reference(p, r.reference_set_id)
    t = build_evidence_template(check, r.scope_id, ref)
    ev = p.evidence_input_root / r.evidence_set_id
    for f in t["files"]:
        assert f["envelope"]["artifact_revision"] == REV and all(c["template"] is True for c in f["envelope"]["cases"])
        write(ev, f["file"], f["envelope"])
    res, cases, _ = run_check(p, r, check, CAT)
    assert not any("error interno" in l for l in res.limitations), res.limitations
    for f in t["files"]:
        assert any("plantilla sin completar" in l and f["file"] in l for l in res.limitations)
        fid = f"evidence:{f['file']}"
        assert not [c for c in cases if fid in c.evidence_ids and c.status.value == "passed"]  # una plantilla sin completar no acredita nada


def test_m05_cases_come_from_the_matrix_and_privileged_roles(tmp_path):
    ref = {"artifact_revision": REV, "M05": {"privileged_roles": ["admin", "soporte"],
           "matrix": [{"matrix_id": "mx1", "kind": "cross_tenant", "actor": "u1", "action": "read", "resource": "caso", "tenant": "B"},
                      {"matrix_id": "mx2", "actor": "u2", "action": "write", "resource": "perfil"}]}}
    t = build_evidence_template("M05", "web-api", ref)
    cases = t["files"][0]["envelope"]["cases"]
    mx = {c["matrix_id"]: c for c in cases if "matrix_id" in c}
    assert mx["mx1"]["kind"] == "cross_tenant" and mx["mx1"]["actor"] == "u1" and mx["mx1"]["tenant"] == "B" and mx["mx1"]["status_code"] is None
    assert mx["mx2"]["kind"] is None  # el operador elige el tipo de prueba
    roles = [c["observations"]["role"] for c in cases if c["kind"] == "mfa_config"]
    assert roles == ["admin", "soporte"]
    # sin matriz: una plantilla por kind
    bare = build_evidence_template("M05", "web-api", {"artifact_revision": REV})
    assert {c["kind"] for c in bare["files"][0]["envelope"]["cases"]} >= {"cross_subject", "cross_tenant", "positive_control", "mfa_config"}


def test_filled_template_round_trips_into_a_real_result(tmp_path):
    ref = {"M05": {"privileged_roles": ["admin"]}}
    p, r = make_target(tmp_path, app={"a.py": "x=1\n"}, reference=ref, evidence={"x.txt": "x"})
    refdoc, _ = load_reference(p, r.reference_set_id)
    env = build_evidence_template("M05", r.scope_id, refdoc, kinds=["mfa_config", "cross_tenant"])["files"][0]["envelope"]
    for c in env["cases"]:
        c.pop("template")
        if c["kind"] == "mfa_config":
            c["observations"]["mfa_required"] = True
        else:
            c.update(status_code=403, foreign_data_returned=False, effects={"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0})
    write(p.evidence_input_root / r.evidence_set_id, "authz-cases.json", env)
    _, cases, _ = run_check(p, r, "M05", CAT)
    got = {c.rule_id: c.status.value for c in cases if c.rule_id in ("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "M05.CROSS_TENANT_ACCESS")}
    assert got == {"M05.PRIVILEGED_MFA_NOT_EVIDENCED": "passed", "M05.CROSS_TENANT_ACCESS": "inconclusive"}


def test_unknown_check_and_kinds_are_reported():
    with pytest.raises(ValueError):
        build_evidence_template("M01", "s")
    t = build_evidence_template("M12", "s", None, kinds=["automated_decision", "nope"])
    assert t["files"][0]["unknown_kinds"] == ["nope"] and [g["kind"] for g in t["files"][0]["guide"]] == ["automated_decision"]
