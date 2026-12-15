"""Regresiones Remediación sobre datos locales sintéticos."""
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest
from helpers import make_target, write, envelope
from verificador_mcp.card import run_card
from verificador_mcp.catalog import Catalog
from verificador_mcp.checks.common import EFFECT_KEYS, eval_deny
from verificador_mcp.config import load_profile
from verificador_mcp.contracts import CardRequest, ControlRequest, SurfaceRequest
from verificador_mcp.control import run_control
from verificador_mcp.manifest import run_acceptance
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import PolicyError, check_policy, run_check
from verificador_mcp.surface import run_surface_coverage

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs/CATALOGO_VALIDACIONES_MCP.json")


def test_revision_in_all_views(tmp_path):
    p = load_profile(ROOT / "examples/good/target.toml")
    ref = json.loads((p.reference_root / "controles-v1.json").read_bytes())
    write(tmp_path, "ref.json", dict(ref, artifact_digest="0"*64))
    p = p.model_copy(update=dict(reference_root=tmp_path, reports_root=tmp_path/"reports"))
    args = dict(target_id=p.target_id, scope_id="scope1", reference_set_id="ref", evidence_set_id="ens-release-12")
    passed = [cid for cid in CAT.controls if run_control(p, ControlRequest(**args, control_id=cid), CAT)[0].technical_result.value == "pass"]
    assert not passed
    assert run_card(p, CardRequest(**args, card_id="F02", point_ids=["F02.P02"]), CAT)[0].technical_result.value != "pass"
    assert not any(s["technical_result"] == "pass" for s in run_surface_coverage(p, SurfaceRequest(**args), CAT)["surfaces"])


def test_missing_snapshot(tmp_path):
    p, q = make_target(tmp_path, reference={"artifact_digest":"0"*64})
    p.repository_root.rmdir()
    result, _, ctx = run_check(p, q, "M05", CAT)
    assert ctx["artifact_digest_match"] is None
    assert result.technical_result.value != "pass"


def test_same_size_same_time(tmp_path):
    f = write(tmp_path, "x", b"a")
    before = tree_digest(tmp_path, [])
    t = f.stat().st_mtime_ns
    f.write_bytes(b"b")
    os.utime(f, ns=(t,t))
    assert before != tree_digest(tmp_path, [])


@pytest.mark.parametrize("count", [None, False, -1, 0.0, "0"])
def test_unknown_effects_cannot_pass(count):
    obs = dict(status_code=403, effects=dict.fromkeys(EFFECT_KEYS, count))
    assert eval_deny(obs)[0].value == "inconclusive"
    obs["effects"]["db_writes"] = 1
    assert eval_deny(obs)[0].value == "failed"


@pytest.mark.parametrize("code", [400, 408, 429, 500])
def test_unrelated_denials(code):
    assert eval_deny(dict(status_code=code, effects=dict.fromkeys(EFFECT_KEYS,0)))[0].value == "inconclusive"


def test_active_environment(tmp_path):
    p, q = make_target(tmp_path, active_tests=True, test_profiles=["demo"])
    p.environment = "production"
    with pytest.raises(PolicyError):
        check_policy(p, q, "M05")


def test_skipped_is_not_success(tmp_path):
    def junit(argv, **kw):
        Path(argv[-1].split("=",1)[1]).write_text('<testsuite><testcase name="test_T01_demo"><skipped/></testcase></testsuite>')
    with patch("subprocess.run", junit):
        assert run_acceptance(tmp_path)["T01"] != "pass"
