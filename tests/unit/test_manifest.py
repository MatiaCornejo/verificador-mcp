"""Manifiesto de construcción: criterio de reglas probadas, reglas de cobertura y campos del SPEC §38.2."""
from pathlib import Path

from verificador_mcp.catalog import Catalog
from verificador_mcp.manifest import COVERAGE_RULES, build_manifest, is_tested, native_rules
from verificador_mcp.registry import implemented_checks

CAT = Catalog(Path(__file__).resolve().parents[2] / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")
FIELDS_38_2 = ("implementation_state", "executor_id", "adapter_ids", "input_schema_id", "assertion_ids",
               "fixture_case_ids", "standard_refs", "limitations")


def test_tested_requires_passed_and_adverse():
    assert is_tested("M01.FIELD_REMOVED", {"passed": ["a"], "review_required": ["b"]})
    assert not is_tested("M01.FIELD_REMOVED", {"passed": ["a"], "inconclusive": ["b"]})  # regla normal: inconclusive no es adverso
    assert not is_tested("M01.FIELD_REMOVED", {"review_required": ["b"]})
    assert not is_tested("M01.FIELD_REMOVED", {"passed": ["a"]})


def test_coverage_rule_counts_inconclusive_as_adverse_and_is_declared():
    assert "M02.SINK_UNAVAILABLE" in COVERAGE_RULES and COVERAGE_RULES["M02.SINK_UNAVAILABLE"]
    assert is_tested("M02.SINK_UNAVAILABLE", {"passed": ["a"], "inconclusive": ["b"]})
    assert not is_tested("M02.SINK_UNAVAILABLE", {"inconclusive": ["b"]})
    assert not is_tested("M02.SINK_UNAVAILABLE", {"passed": ["a"]})
    m = build_manifest(CAT, assertions={"M02.SINK_UNAVAILABLE": {"passed": ["V1"], "inconclusive": ["V2"]}})
    (cov,) = [c for c in m["coverage_rules"] if c["rule_id"] == "M02.SINK_UNAVAILABLE"]
    assert cov["tested"] is True and cov["adverse_outcome_accepted"] == "inconclusive" and cov["reason"]
    rule = next(r for r in m["checks"]["M02"]["rules"] if r["rule_id"] == "M02.SINK_UNAVAILABLE")
    assert rule["tested"] is True and rule["coverage_rule"] is True
    other = next(r for r in m["checks"]["M02"]["rules"] if r["rule_id"] == "M02.CANARY_LEAK")
    assert other["coverage_rule"] is False


def test_every_entry_has_38_2_fields_and_empty_ones_are_explained():
    m = build_manifest(CAT)
    for group in ("checks", "controls", "points", "surfaces"):
        for key, item in m[group].items():
            for f in FIELDS_38_2:
                assert f in item, (group, key, f)
            for f in ("adapter_ids", "assertion_ids", "fixture_case_ids", "standard_refs"):
                if not item[f]:
                    assert item["empty_field_reasons"].get(f), (group, key, f)
    assert len(m["surfaces"]) == 40
    assert all(s["assertion_ids"] and s["executor_id"] for s in m["surfaces"].values())


def test_surface_fixtures_respect_platform_attribution():
    nat = native_rules(implemented_checks())
    assert {"M01.UNREGISTERED_PERMISSION", "M06.DEVICE_BACKUP_ENABLED", "M11.CLEARTEXT_OR_INSECURE_CLIENT"} <= nat
    assertions = {"M01.UNREGISTERED_PERMISSION": {"passed": ["N1"], "review_required": ["N2"]},
                  "M01.UNCLASSIFIED_FIELD": {"passed": ["W1"], "review_required": ["W2"]}}
    s = build_manifest(CAT, assertions=assertions)["surfaces"]
    assert s["WEB01"]["fixture_case_ids"] == ["W1", "W2"]          # la regla nativa no se cuenta en web
    assert s["MOB03"]["fixture_case_ids"] == ["N1", "N2"]          # lector nativo estático: solo reglas nativas
    assert s["MOB12"]["fixture_case_ids"] == [] and "Y04" in s["MOB12"]["empty_field_reasons"]["fixture_case_ids"]
    assert "M01.UNREGISTERED_PERMISSION" in s["WEB01"]["assertion_ids"]  # enlazable vía surface_assertions
    assert "readers.native" not in s["WEB01"]["adapter_ids"] and "readers.native" in s["MOB03"]["adapter_ids"]
    assert "readers.native" not in s["MOB12"]["adapter_ids"]


def test_probe_available_is_false_without_probe_id():
    m = build_manifest(CAT)
    for c in m["checks"].values():
        for r in c["rules"]:
            if not r["probe_id"]:
                assert r["probe_available"] is False, r["rule_id"]


def test_adapter_ids_are_derived_per_check():
    m = build_manifest(CAT)
    assert "readers.schema" in m["checks"]["M01"]["adapter_ids"] and "readers.native" in m["checks"]["M01"]["adapter_ids"]
    assert "evidence-cases/1" in m["checks"]["M12"]["adapter_ids"] and "readers.schema" not in m["checks"]["M12"]["adapter_ids"]
    assert "probe:sbom-syft" in m["checks"]["M12"]["adapter_ids"]
