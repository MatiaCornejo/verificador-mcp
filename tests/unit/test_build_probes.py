"""Sondas sbom-syft y sca-grype (SPEC §30.9; propuesta F10). Parsers sobre salidas reales de syft 1.55 / grype 0.121."""
import json
import os
import stat
from pathlib import Path

from helpers import make_target
from verificador_mcp.catalog import Catalog
from verificador_mcp.contracts import ReasonCode, TechnicalResult as R
from verificador_mcp.manifest import build_manifest
from verificador_mcp.probes import IMPLEMENTED_PROBES
from verificador_mcp.probes.build_tools import find_tool, parse_grype, parse_syft, run_grype, run_syft
from verificador_mcp.repo_digest import tree_digest
from verificador_mcp.runner import run_check

ROOT = Path(__file__).resolve().parents[2]
FX = ROOT / "tests" / "fixtures" / "build_tools"
CAT = Catalog(ROOT / "catalogs" / "CATALOGO_VALIDACIONES_MCP.json")


def load(name):
    return json.loads((FX / name).read_text())


def fake_tools(tmp, *, db_built=None, valid=True, grype_rc=0, syft_rc=0):
    """Binarios simulados que devuelven las salidas reales capturadas y registran argv y entorno."""
    d = tmp / "bin"
    d.mkdir(parents=True)
    log = tmp / "calls.log"
    db = load("grype_db_status.json")
    db["valid"] = valid
    if db_built:
        db["built"] = db_built
    (tmp / "db.json").write_text(json.dumps(db))
    if os.name == "nt":
        import shutil
        from windows_fixture import install
        for filename in ("syft_version.json", "syft_cyclonedx.json", "grype_version.json", "grype.json"):
            shutil.copyfile(FX / filename, d / filename)
        shutil.copyfile(tmp / "db.json", d / "db.json")
        install(d / "syft.exe", syft_rc)
        install(d / "grype.exe", grype_rc)
        return d, log
    syft = f'''#!/bin/sh
echo "syft $* | AUTO=$SYFT_CHECK_FOR_APP_UPDATE" >> {log}
case "$1" in
  version) cat {FX}/syft_version.json ;;
  scan) [ {syft_rc} -ne 0 ] && echo "boom" >&2 && exit {syft_rc}; cat {FX}/syft_cyclonedx.json ;;
esac
'''
    grype = f'''#!/bin/sh
echo "grype $* | DBAUTO=$GRYPE_DB_AUTO_UPDATE AGE=$GRYPE_DB_VALIDATE_AGE UPD=$GRYPE_CHECK_FOR_APP_UPDATE" >> {log}
case "$1 $2" in
  "db status") cat {tmp}/db.json ;;
  "version -o") cat {FX}/grype_version.json ;;
  *) [ {grype_rc} -ne 0 ] && echo "boom" >&2 && exit {grype_rc}; cat {FX}/grype.json ;;
esac
'''
    for name, body in (("syft", syft), ("grype", grype)):
        (d / name).write_text(body)
        (d / name).chmod((d / name).stat().st_mode | stat.S_IXUSR)
    return d, log


def test_parsers_on_real_outputs():
    s = parse_syft(load("syft_cyclonedx.json"), load("syft_version.json"), scope="repository_root", timestamp="2026-10-25T00:00:00Z", artifact_digest="abc")
    assert s["kind"] == "sbom" and s["tool"] == "syft" and s["tool_version"] == "1.55.0" and s["components"] == 3 and s["findings"] == []
    g = parse_grype(load("grype.json"), load("grype_version.json"), load("grype_db_status.json"), scope="repository_root", timestamp="2026-10-25T00:00:00Z", artifact_digest="abc")
    assert g["kind"] == "sca" and g["tool"] == "grype" and g["tool_version"] == "0.121.0" and g["advisory_db_date"].startswith("2026-10-25")
    sev = sorted(f["severity"] for f in g["findings"])
    assert sev.count("high") == 4 and sev.count("medium") == 4 and sev.count("low") == 1 and all(f["id"] and f["package"] for f in g["findings"])
    inval = parse_grype(load("grype.json"), {}, {"valid": False, "built": "2020-01-01T00:00:00Z"}, scope="s", timestamp="t", artifact_digest=None)
    assert inval["advisory_db_date"] is None  # una base inválida no acredita fecha


def test_probe_runs_fixed_argv_without_network_or_auto_update(tmp_path):
    d, log = fake_tools(tmp_path)
    app = tmp_path / "snap"
    app.mkdir()
    r = run_syft(app, d, timeout=20, scope="repository_root", timestamp="t", artifact_digest="x")
    g = run_grype(app, d, timeout=20, scope="repository_root", timestamp="t", artifact_digest="x", db_dir="/grype-db")
    assert r["ok"] and g["ok"]
    calls = log.read_text().splitlines()
    assert any(c.startswith(f"syft scan dir:{app} -o cyclonedx-json -q") for c in calls)
    assert any(c.startswith(f"grype dir:{app} -o json -q") and "DBAUTO=false" in c and "AGE=false" in c and "UPD=false" in c for c in calls)
    assert any(c.startswith("grype db status -o json") for c in calls)
    assert all("update" not in c.split("|")[0] for c in calls)  # nunca ejecuta `grype db update`


def test_probe_failure_modes_never_produce_an_observation(tmp_path):
    app = tmp_path / "snap"
    app.mkdir()
    assert run_syft(app, None, timeout=5, scope="s", timestamp="t", artifact_digest=None)["error_kind"] == "not_installed"
    d, _ = fake_tools(tmp_path / "a", valid=False)
    res = run_grype(app, d, timeout=5, scope="s", timestamp="t", artifact_digest=None, db_dir=None)
    assert not res["ok"] and res["error_kind"] == "advisory_db" and "no descarga" in res["error"]
    d, _ = fake_tools(tmp_path / "b", grype_rc=2, syft_rc=3)
    assert run_grype(app, d, timeout=5, scope="s", timestamp="t", artifact_digest=None, db_dir=None)["error_kind"] == "run"
    assert run_syft(app, d, timeout=5, scope="s", timestamp="t", artifact_digest=None)["error_kind"] == "run"
    assert find_tool(tmp_path / "b" / "bin", "inexistente") is None


def m12(tmp, *, scanners, ref=None, mode_probe=True, app=None):
    app = app or {"requirements.txt": "flask==0.12\n"}
    base = {"M12": {"max_advisory_age_days": 36500, "blocking_severities": ["critical", "high"]}}
    for k, v in (ref or {}).items():
        base["M12"][k] = v
    p, r = make_target(tmp, app=app, reference=base, evidence={"x.txt": "x"}, active_tests=mode_probe, test_profiles=("tp1",) if mode_probe else ())
    p = p.model_copy(update={"scanners_dir": scanners, "probe_timeout_s": 20})
    res, cases, _ = run_check(p, r, "M12", CAT)
    return p, res, cases


def by(cases, rule):
    return [c for c in cases if c.rule_id == rule]


def test_m12_executes_probes_and_evaluates_their_output_as_own_evidence(tmp_path):
    d, _ = fake_tools(tmp_path / "t")
    p, res, cases = m12(tmp_path / "a", scanners=d)
    build = [c for c in cases if c.rule_id.startswith("M12.BUILD_")]
    assert build and {c.origin.value for c in build} == {"executed_by_verifier"}
    (find,) = by(cases, "M12.BUILD_FINDING_REPORTED")
    assert find.status.value == "failed" and "4 hallazgo(s) bloqueantes" in find.observed and res.technical_result is R.fail
    assert by(cases, "M12.BUILD_TOOL_METADATA_MISSING") and {c.status.value for c in by(cases, "M12.BUILD_TOOL_METADATA_MISSING")} == {"passed"}
    # severidades que no incluyen high: sin hallazgos bloqueantes
    _, res, cases = m12(tmp_path / "b", scanners=d, ref={"blocking_severities": ["critical"]})
    assert by(cases, "M12.BUILD_FINDING_REPORTED")[0].status.value == "passed"


def test_m12_probe_artifact_digest_and_stale_advisories(tmp_path):
    d, _ = fake_tools(tmp_path / "t")
    from verificador_mcp.checks.base import SKIP_DIRS

    app = {"requirements.txt": "flask==0.12\n"}
    p0, _, _ = m12(tmp_path / "probe", scanners=d, app=app)
    digest = tree_digest(p0.repository_root, SKIP_DIRS)["sha256"]
    _, _, ok = m12(tmp_path / "c1", scanners=d, app=app, ref={"expected_artifact_digest": digest})
    assert {c.status.value for c in by(ok, "M12.BUILD_ARTIFACT_MISMATCH")} == {"passed"}
    _, _, bad = m12(tmp_path / "c2", scanners=d, app=app, ref={"expected_artifact_digest": "0" * 64})
    assert {c.status.value for c in by(bad, "M12.BUILD_ARTIFACT_MISMATCH")} == {"failed"}
    old, _ = fake_tools(tmp_path / "old", db_built="2020-01-01T00:00:00Z")
    _, _, stale = m12(tmp_path / "c3", scanners=old, ref={"max_advisory_age_days": 30})
    assert by(stale, "M12.BUILD_ADVISORY_STALE")[0].status.value == "review_required"


def test_m12_without_tools_or_with_invalid_database_is_inconclusive_with_reason_code(tmp_path):
    _, res, cases = m12(tmp_path / "a", scanners=None)
    miss = [c for c in cases if c.rule_id.startswith("M12.BUILD_") and c.origin.value == "executed_by_verifier"]
    assert miss and {c.status.value for c in miss} == {"inconclusive"} and {c.reason_code for c in miss} == {ReasonCode.CAPABILITY_NOT_IMPLEMENTED}
    d, _ = fake_tools(tmp_path / "t", valid=False)
    _, res, cases = m12(tmp_path / "b", scanners=d)
    sca = by(cases, "M12.BUILD_FINDING_REPORTED")
    assert {c.status.value for c in sca} == {"inconclusive"} and {c.reason_code for c in sca} == {ReasonCode.EVIDENCE_NOT_PROVIDED}
    assert res.technical_result is not R.pass_


def test_inspect_mode_never_runs_the_scanners(tmp_path):
    d, log = fake_tools(tmp_path / "t")
    _, res, cases = m12(tmp_path / "a", scanners=d, mode_probe=False)
    assert not log.exists() and not [c for c in cases if c.origin.value == "executed_by_verifier"]


def test_probes_are_registered_and_rules_are_not_reported_as_missing_probes():
    assert {"sbom-syft", "sca-grype"} <= IMPLEMENTED_PROBES
    m = build_manifest(CAT)
    assert "syft" not in m["complete_delivery_reason"] and "grype" not in m["complete_delivery_reason"]
    assert not [r for r in m["checks"]["M12"]["rules_without_probe"] if r.startswith("M12.BUILD_")]  # las reglas de build ya tienen sonda


def test_m12_stores_sbom_and_grype_output_as_redacted_evidence(tmp_path):
    from verificador_mcp.runner import run_check

    d, _ = fake_tools(tmp_path / "t")
    base = {"M12": {"max_advisory_age_days": 36500, "blocking_severities": ["critical", "high"]}}
    p, r = make_target(tmp_path / "a", app={"requirements.txt": "flask==0.12\n"}, reference=base, evidence={"x.txt": "x"}, active_tests=True, test_profiles=("tp1",))
    p = p.model_copy(update={"scanners_dir": d, "probe_timeout_s": 20})
    res, _, ctxd = run_check(p, r, "M12", CAT, write=True)
    out = next(p.reports_root.iterdir())
    sbom, sca = out / "evidence-redacted" / "syft-sbom.cdx.json", out / "evidence-redacted" / "grype-report.json"
    assert json.loads(sbom.read_text())["components"] and json.loads(sca.read_text())["matches"]
    man = {e["evidence_id"]: e for e in json.loads((out / "evidence-manifest.json").read_text())}
    assert man["probe:syft"]["file"] == "evidence-redacted/syft-sbom.cdx.json" and man["probe:grype"]["file"] == "evidence-redacted/grype-report.json"
    assert man["probe:grype"]["origin"] == "executed_by_verifier" and len(man["probe:grype"]["sha256"]) == 64 and man["probe:grype"]["redaction_kinds"] == ["EMAIL"] and "nvd@nist.gov" not in sca.read_text()
    # sin herramientas no hay archivos de evidencia inventados
    p2, r2 = make_target(tmp_path / "b", app={"requirements.txt": "x\n"}, reference=base, evidence={"x.txt": "x"}, active_tests=True, test_profiles=("tp1",))
    run_check(p2, r2, "M12", CAT, write=True)
    assert not list((next(p2.reports_root.iterdir()) / "evidence-redacted").iterdir())


def test_m12_finding_summary_groups_by_unique_cve_and_library(tmp_path):
    d, _ = fake_tools(tmp_path / "t")
    _, _, cases = m12(tmp_path / "a", scanners=d)
    (c,) = by(cases, "M12.BUILD_FINDING_REPORTED")
    assert "vulnerabilidad(es) única(s)" in c.observed and "requests 2.19.0" in c.observed and "evidence-redacted/grype-vulnerabilities.json" in c.observed
    assert len(c.observed) < 1500 and "GHSA-" not in c.observed  # CVE como clave cuando existe; sin lista de avisos


def test_email_redaction_keeps_package_coordinates_but_redacts_real_addresses():
    from verificador_mcp.redaction import redact

    assert "[REDACTED:EMAIL]" in redact("contacto: ana.perez@example.cl") and "ana.perez" not in redact("ana.perez@example.cl")
    assert "[REDACTED:EMAIL]" in redact("nvd@nist.gov") and "[REDACTED:EMAIL]" in redact("a@sub.dominio.com")
    for coord in ("pkg:npm/foo@1.2.3", "pkg:pypi/flask@0.12", "flask@0.12", "@vitest/ui@2.1.0"):
        assert redact(coord) == coord


def test_m12_writes_unique_vulnerability_table_with_cves_and_libraries(tmp_path):
    d, _ = fake_tools(tmp_path / "t")
    base = {"M12": {"max_advisory_age_days": 36500, "blocking_severities": ["critical", "high"]}}
    p, r = make_target(tmp_path / "a", app={"requirements.txt": "flask==0.12\n"}, reference=base, evidence={"x.txt": "x"}, active_tests=True, test_profiles=("tp1",))
    p = p.model_copy(update={"scanners_dir": d, "probe_timeout_s": 20})
    run_check(p, r, "M12", CAT, write=True)
    out = next(p.reports_root.iterdir())
    rows = json.loads((out / "evidence-redacted" / "grype-vulnerabilities.json").read_text())
    assert rows and all(x["vulnerability"].startswith("CVE-") and x["packages"] and x["advisories"] for x in rows)
    assert any("requests 2.19.0" in x["packages"] for x in rows)
    man = {e["evidence_id"]: e for e in json.loads((out / "evidence-manifest.json").read_text())}
    assert man["probe:grype-summary"]["file"] == "evidence-redacted/grype-vulnerabilities.json"
