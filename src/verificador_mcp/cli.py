"""Interfaz de consola para verificaciones en Docker."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import PRODUCT_VERSION
from .card import run_card
from .catalog import Catalog
from .config import load_profile
from .contracts import CardRequest, CheckRequest, TraceabilityRequest
from .registry import TOOL_BY_CHECK
from .runner import PolicyError, run_check
from .server import DEFAULT_CATALOG
from .traceability import run_traceability


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="verificador-cli", description="Ejecuta un check, una ficha o la trazabilidad y escribe el reporte.")
    ap.add_argument("--version", action="version", version="%(prog)s " + PRODUCT_VERSION)
    ap.add_argument("what", help="M01..M12, F01..F10 o trace")
    ap.add_argument("--profile", required=True)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--reference", required=True)
    ap.add_argument("--evidence")
    ap.add_argument("--mode", default="inspect", choices=["inspect", "isolated_test"])
    ap.add_argument("--test-profile")
    ap.add_argument("--points", nargs="*", help="sólo fichas: subconjunto de point_ids")
    ap.add_argument("--mappings", nargs="*", help="sólo trace: mapping_ids TRxx")
    a = ap.parse_args(argv)
    profile = load_profile(Path(a.profile))
    cat = Catalog(DEFAULT_CATALOG)
    base = dict(target_id=profile.target_id, scope_id=a.scope, mode=a.mode, reference_set_id=a.reference,
                evidence_set_id=a.evidence, test_profile_id=a.test_profile)
    try:
        if a.what in TOOL_BY_CHECK:
            res, _, _ = run_check(profile, CheckRequest(**base), a.what, cat)
            out = {"report_id": res.report_id, "check_id": res.check_id, "technical_result": res.technical_result.value,
                   "coverage": res.coverage.model_dump(), "findings": [f.rule_id for f in res.findings]}
        elif a.what.startswith("F"):
            res, _ = run_card(profile, CardRequest(**base, card_id=a.what, point_ids=a.points), cat)
            out = {"report_id": res.report_id, "card_id": a.what, "technical_result": res.technical_result.value, "technical_coverage": res.technical_coverage}
        elif a.what == "trace":
            r = run_traceability(profile, TraceabilityRequest(**base, mapping_ids=a.mappings), cat)
            out = {"report_id": r["report_id"], "technical_result": r["technical_result"], "coverage": r["coverage"], "errors": sorted({f["error"] for f in r["findings"]})}
        else:
            ap.error("what debe ser M01..M12, F01..F10 o trace")
    except PolicyError as e:
        print(f"rechazado: {e}")
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0
