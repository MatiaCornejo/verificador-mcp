"""Fase 4: catálogo local de referencias normativas (ASVS 5.0.0, MASVS 2.1.0, TCASVS 5.0.2)."""
import hashlib
import json
import shutil
from pathlib import Path

from helpers import make_target
from test_card_trace import errs, link, trace
from verificador_mcp import standards
from verificador_mcp.catalog import Catalog
from verificador_mcp.registry import implemented_checks
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")


def test_local_catalogs_match_manifest_and_official_counts():
    man = json.loads((ROOT / "catalogs" / "standards" / "MANIFEST.json").read_text())
    for name, meta in man["catalogs"].items():
        assert hashlib.sha256((ROOT / "catalogs" / "standards" / name).read_bytes()).hexdigest() == meta["sha256"], name
    ed = standards.editions()
    assert (ed["OWASP_ASVS:5.0.0"]["count"], ed["OWASP_MASVS:2.1.0"]["count"], ed["OWASP_TCASVS:5.0.2"]["count"]) == (345, 24, 132)
    assert ed["OWASP_MASVS:2.1.0"]["commit"] == "8e133d09f4140518ed04cc254b18be9ff4990ffc" and not standards.problems()  # lo externo conserva su commit fijado
    assert standards.chapters("ASVS", "5.0.0") >= {"V8", "V11", "V14"} and standards.chapters("TCASVS", "5.0.2") == {f"V{i}" for i in range(1, 7)}


def test_the_nine_selected_exact_references_resolve_in_official_sources():
    states = standards.exact_reference_states(CAT.raw["selected_exact_project_references"])
    assert len(states) == 9 and {s["validation_state"] for s in states} == {"official_identifier_checked"}
    by = {s["identifier"]: s for s in states}
    assert by["v5.0.0-14.2.7"]["level"] == 3 and by["v5.0.0-11.4.2"]["level"] == 2 and "key derivation" in by["v5.0.0-11.4.2"]["official_text"]
    assert standards.lookup("MASVS", "2.1.0", "MASVS-PRIVACY-4")["statement"].startswith("The app offers user control")


def test_project_map_only_references_real_identifiers_and_implemented_rules():
    rules = {r.rule_id for c in implemented_checks().values() for r in c.rules}
    pm = standards.load()["_map"]
    assert pm["mapping_state"] == "agent_proposed" and pm["mapping_validation"] == "requires_human_justification"
    for rid, refs in pm["rules"].items():
        assert rid in rules, rid
        for ref in refs:
            std, ed, ident = ref.split(":", 2)
            assert standards.lookup(std, ed, ident), ref  # no se inventa ningún ID
    assert standards.refs_for_rule("M05.CROSS_TENANT_ACCESS") == ["OWASP_ASVS@5.0.0:v5.0.0-8.2.2"] and standards.refs_for_rule("M01.MISSING_OWNER") == []


def test_tampered_local_catalog_is_declared_and_not_used(tmp_path, monkeypatch):
    cats = tmp_path / "catalogs"
    shutil.copytree(ROOT / "catalogs" / "standards", cats / "standards")
    shutil.copy(ROOT / "catalogs" / "normativa.json", cats / "normativa.json")
    p = cats / "standards" / "masvs-2.1.0.json"
    p.write_text(p.read_text().replace("minimizes access", "maximizes access"))
    # El catálogo operativo es hermano de standards/ (standards_dir = parent / "standards"), como en Dockerfile y container.sh.
    monkeypatch.setenv("VERIFICADOR_CATALOG", str(cats / "CATALOGO_VALIDACIONES_MCP.json"))
    assert any("masvs-2.1.0.json" in x and "sha256" in x for x in standards.problems())
    assert standards.lookup("MASVS", "2.1.0", "MASVS-PRIVACY-1") is None and standards.lookup("ASVS", "5.0.0", "v5.0.0-8.2.2")


def test_findings_carry_verified_standard_refs_and_context_records_sources(tmp_path):
    from helpers import envelope

    ev = {"authz-cases.json": envelope("M05", [{"case_id": "c1", "kind": "cross_tenant", "status_code": 200, "foreign_data_returned": True,
                                              "effects": {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}}])}
    p, r = make_target(tmp_path, reference={"M05": {}}, evidence=ev)
    res, _, ctx = run_check(p, r, "M05", CAT, write=True)
    f = next(x for x in res.findings if x.rule_id == "M05.CROSS_TENANT_ACCESS")
    assert f.standard_refs == ["OWASP_ASVS@5.0.0:v5.0.0-8.2.2"]
    assert any(l.startswith("standard_refs:") and "requires_human_justification" in l for l in res.limitations)
    out = json.loads(next((p.reports_root).glob("*/context.json")).read_text())
    ns = out["normative_sources"]
    assert ns["law"]["version"] == "2026-12-01" and ns["standards"]["OWASP_TCASVS:5.0.2"]["count"] == 132 and len(ns["law"]["files"]) == 3


def test_normativa_hashes_match_the_stored_law_texts():
    n = standards.normativa()
    for name, digest in n["files"].items():
        assert hashlib.sha256((ROOT / "docs" / "normativa" / name).read_bytes()).hexdigest() == digest


def test_traceability_validates_identifiers_against_the_local_catalog(tmp_path):
    ok = trace(tmp_path / "a", {"links": [link(identifier="v5.0.0-8.2.2", mapping_id="TR03", rule_ids=["M05.CROSS_TENANT_ACCESS"], justification="x"),
                                          link(standard="OWASP_TCASVS", edition="5.0.2", identifier="V3.1.1", platform="desktop", mapping_id="TR03", rule_ids=["M09.RETENTION_BOUNDARY"]),
                                          link(standard="MASVS", edition="2.1.0", identifier="MASVS-PRIVACY-1", platform="mobile", mapping_id="TR03", rule_ids=["M10.UNREGISTERED_DESTINATION"])]}, mapping_ids=["TR03"])
    assert not [f for f in ok["findings"] if f["error"] == "UNKNOWN_REFERENCE"] and ok["coverage"]["atomic_links_resolved"] == 3 and ok["coverage"]["atomic_links_pending"] == 0
    assert {s["validation_state"] for s in ok["official_references"]} == {"official_identifier_checked"}
    bad = trace(tmp_path / "b", {"links": [link(identifier="v5.0.0-8.2.99", mapping_id="TR03", rule_ids=["M05.CROSS_TENANT_ACCESS"]),
                                           link(standard="OWASP_TCASVS", edition="5.0.2", identifier="V3.9.9", platform="desktop", mapping_id="TR03", rule_ids=["M09.RETENTION_BOUNDARY"])]}, mapping_ids=["TR03"])
    assert "UNKNOWN_REFERENCE" in errs(bad) and bad["technical_result"] == "fail"
    iso_ok = trace(tmp_path / "c", {"links": [link(standard="ISO27002:2022", identifier="8.24", edition="2022", platform="web", mapping_id="TR05")]}, mapping_ids=["TR05"])
    assert iso_ok["links"][0]["reference_integrity"] == "ok"  # el documento ISO del proyecto desarrolla el 8.24
    iso_missing = trace(tmp_path / "d", {"links": [link(standard="ISO27002:2022", identifier="5.8", edition="2022", platform="web", mapping_id="TR05")]}, mapping_ids=["TR05"])
    assert iso_missing["links"][0]["reference_integrity"] == "unknown_reference"  # numeral que ese documento no desarrolla: se reporta, no se acepta
    other = trace(tmp_path / "e", {"links": [link(standard="ISO27017:2015", identifier="5.1", edition="2015", platform="web", mapping_id="TR05")]}, mapping_ids=["TR05"])
    assert other["links"][0]["reference_integrity"] == "pending_source"  # norma sin fuente local: pendiente, no inventada


def test_every_surface_standard_reference_exists_in_the_official_sources():
    r = standards.check_surface_references(CAT.raw["platform_profiles"])
    assert r["checked"] >= 60 and r["unresolved"] == [], r["unresolved"]  # capítulos y requisitos citados por las 40 superficies


def test_unresolvable_surface_references_are_reported_not_ignored():
    fake = [{"surfaces": [{"surface_id": "X1", "project_standard_reference": "ASVS5:V99,8.2.99"},
                          {"surface_id": "X2", "project_standard_reference": "MASVS2.1:NOPE"},
                          {"surface_id": "X3", "project_standard_reference": "ISO27002:2022:8.24"}]}]
    bad = standards.check_surface_references(fake)["unresolved"]
    assert {(b["surface_id"], b["token"]) for b in bad} == {("X1", "V99"), ("X1", "8.2.99"), ("X2", "NOPE"), ("X3", "ISO27002")}


def test_local_sources_come_from_compliance_security_and_agree_with_the_external_ones():
    ed = standards.editions()
    assert ed["OWASP_ASVS:5.0.0"]["origin"] == "compliance-security" and ed["OWASP_ASVS:5.0.0"]["count"] == 345
    assert {k: ed[k]["origin"] for k in ("OWASP_MASWE:1.0", "OWASP_TOP10:2025", "ISO_27002:2022")} == {k: "compliance-security" for k in ("OWASP_MASWE:1.0", "OWASP_TOP10:2025", "ISO_27002:2022")}
    assert ed["OWASP_MASVS:2.1.0"]["origin"] == ed["OWASP_TCASVS:5.0.2"]["origin"] == "external"  # no están en la carpeta del proyecto
    masvs = json.loads((ROOT / "catalogs" / "standards" / "masvs-2.1.0.json").read_text())
    assert all(e["in_local_maswe_mapping"] for e in masvs["entries"])  # los 24 controles aparecen en el mapeo MASWE→MASVS de la carpeta
    asvs = json.loads((ROOT / "catalogs" / "standards" / "asvs-5.0.0.json").read_text())
    assert all(s["path"].startswith("ASVS 5.0/") and len(s["sha256"]) == 64 for s in asvs["sources"])
    assert standards.lookup("ISO27002", "2022", "8.25") and standards.lookup("MASWE", "1.0", "MASWE-0066") and standards.lookup("TOP10", "2025", "A01:2025")


def test_source_hashes_match_the_files_in_compliance_security():
    src = ROOT / "compliance-security"
    for name in ("asvs-5.0.0.json", "maswe-1.0.json", "top10-2025.json", "iso27002-2022.json"):
        for s in json.loads((ROOT / "catalogs" / "standards" / name).read_text())["sources"]:
            assert hashlib.sha256((src / s["path"]).read_bytes()).hexdigest() == s["sha256"], s["path"]  # la carpeta no cambió desde que se construyó el catálogo


def test_family_text_references_are_checked_and_missing_iso_numerals_are_reported():
    fam = [{"mapping_id": "TRX", "iso_project_references": "8.24, 8.25 a 8.27, 5.8", "asvs_project_references": "V8 autorización, v5.0.0-8.2.2 acceso por objeto, V99",
            "mobile_desktop_project_references": "MASVS-PRIVACY-1/ 3, MASVS-STORAGE, TCASVS V3/ V9"}]
    r = standards.check_family_references(fam)
    assert {u["token"] for u in r["ISO_27002:2022"]["unresolved"]} == {"5.8"} and r["ISO_27002:2022"]["checked"] == 5
    assert {u["token"] for u in r["OWASP_ASVS:5.0.0"]["unresolved"]} == {"V99"}
    assert {u["token"] for u in r["OWASP_TCASVS:5.0.2"]["unresolved"]} == {"V9"} and not r["OWASP_MASVS:2.1.0"]["unresolved"]
    assert standards._expand_iso("5.15 a 5.18, 8.11 masking") == ["5.15", "5.16", "5.17", "5.18", "8.11"]
    real = standards.check_family_references(CAT.raw["traceability_families"])
    assert not real["OWASP_ASVS:5.0.0"]["unresolved"] and not real["OWASP_TCASVS:5.0.2"]["unresolved"] and not real["OWASP_MASVS:2.1.0"]["unresolved"]


def test_extension_rule_articles_match_the_law_text_in_compliance_security():
    import re

    n = standards.normativa()
    ley = ROOT / "compliance-security" / "Ley" / "Ley 21719.md"
    (rel, digest), = n["project_sources"].items()
    assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest
    norm = lambda t: re.sub(r"\s+", " ", t)
    mine, theirs = norm((ROOT / "docs" / "normativa" / "ley-19628-version-2026-12-01.txt").read_text(encoding="utf-8")), norm(ley.read_text(encoding="utf-8"))
    for art in ("8° bis", "14 quinquies", "15 bis", "16 ter"):  # fundamento de las reglas de extensión
        a, b = (re.search(rf"Artículo {re.escape(art)}\.-(.{{0,600}})", t) for t in (mine, theirs))
        assert a and b and a.group(1) == b.group(1), art
