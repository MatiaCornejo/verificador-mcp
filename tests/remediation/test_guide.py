"""Oráculos independientes de los tres escenarios citados por la ficha piloto."""
import json
from pathlib import Path

import pytest
from helpers import make_target, write
from verificador_mcp.checks.base import SKIP_DIRS
from verificador_mcp.remediation.catalog import load_catalog
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import run_check


@pytest.mark.parametrize("variant", ["good", "bad", "missing"], ids=["M04.FAST_HASH.good", "M04.FAST_HASH.bad", "M04.FAST_HASH.missing"])
def test_guide_oracles(tmp_path, variant):
    catalog, _ = load_catalog()
    assert "M04.FAST_HASH." + variant in catalog.pilot.test_refs
    p, request = make_target(tmp_path, app={"sample.txt":"demo"})
    p.remediation_enabled = True
    reference = {"artifact_revision":"r1", "artifact_digest":tree_digest(p.repository_root,SKIP_DIRS)["sha256"],
                 "M04":{"baseline":{"argon2":{"m_min":19456,"t_min":2,"p_min":1}}}}
    write(p.reference_root, "ref1.json", reference)
    if variant != "missing":
        path = Path(__file__).resolve().parents[2]/"examples/good/test-evidence/ens-release-12/credentials.json"
        sample = json.loads(path.read_bytes())["items"][0] if variant == "good" else {"user":"synthetic","stored":"b"*32}
        write(p.evidence_input_root/"ev1","credentials.json",
              {"artifact_revision":"r1","scope_id":"scope1","items":[sample]})
    result, cases, _ = run_check(p, request, "M04")
    selected = [c.status.value for c in cases if c.rule_id == "M04.FAST_HASH"]
    if variant == "missing":
        assert "passed" not in selected and result.technical_result.value != "pass"
    else:
        assert selected == (["passed"] if variant == "good" else ["failed"])
