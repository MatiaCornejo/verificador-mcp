import hashlib
import json
from pathlib import Path

import pytest
from verificador_mcp.config import load_profile
from verificador_mcp.checks.base import SKIP_DIRS
from verificador_mcp.repo_digest import tree_digest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("name", ["demo", "credenciales", "contexto"])
def test_example_revision(name):
    profile = load_profile(ROOT / "examples" / name / "target.toml")
    reference = json.loads((profile.reference_root / "demo.json").read_bytes())
    assert tree_digest(profile.repository_root, SKIP_DIRS)["sha256"] == reference["artifact_digest"]


@pytest.mark.parametrize("name", ["good", "bad"])
def test_evidence_structure(name):
    folder = ROOT / "examples" / name / "test-evidence/ens-release-12"
    data = {file.stem: json.loads(file.read_bytes()) for file in folder.glob("*.json")}
    assert data["assessments"]["assessments"][0]["category"] == "health"
    assert any(case["kind"] == "restore_test" and case["observations"]["suppressions_applied_before_open"] is True
               for case in data["backup-cases"]["cases"])
    for key in ("credentials", "decisions", "provenance"):
        assert data[key]["scope_id"] == "scope1" and data[key]["artifact_revision"] == "release-12"
    assert data["provenance"]["items"][0]["sha256"] == "sha256:" + hashlib.sha256((folder / "syn.csv").read_bytes()).hexdigest()


def test_source_pins():
    for line in (ROOT / "docs/fuentes/origen.sha256").read_text(encoding="utf8").splitlines():
        expected, path = line.split("  ", 1)
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == expected, path
    catalog = json.loads((ROOT / "catalogs/CATALOGO_VALIDACIONES_MCP.json").read_bytes())
    assert len(catalog["legal_controls"]) == 27
    assert len(catalog["cards"]) == 10
    assert len(catalog["points"]) == 112
    assert "M03" in next(control["check_ids"] for control in catalog["legal_controls"] if control["control_id"] == "C12")

