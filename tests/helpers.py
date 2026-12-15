"""Constructor de objetivos sintéticos para tests (fixtures defectuosa/correcta por regla)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from verificador_mcp.config import TargetProfile
from verificador_mcp.contracts import CheckRequest

REV = "release-12"


def write(root: Path, rel: str, content) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, (dict, list)):
        content = json.dumps(content, ensure_ascii=False, indent=2)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_bytes(content.encode("utf-8"))
    return p


def make_target(
    tmp: Path,
    *,
    app: Optional[dict] = None,
    reference: Optional[dict] = None,
    evidence: Optional[dict] = None,
    platforms=("web", "api"),
    active_tests=False,
    test_profiles=(),
    bind_lists=True,
    evidence_set="ev1",
    test_targets=(),
    runners_dir=None,
) -> tuple[TargetProfile, CheckRequest]:
    for rel, c in (app or {}).items():
        write(tmp / "app", rel, c)
    (tmp / "app").mkdir(parents=True, exist_ok=True)
    ref = {"artifact_revision": REV}
    ref.update(reference or {})
    write(tmp / "refs", "ref1.json", ref)
    (tmp / "evidence" / evidence_set).mkdir(parents=True, exist_ok=True)
    for rel, c in (evidence or {}).items():
        if bind_lists and isinstance(c, list) and rel in ("credentials.json", "decisions.json", "provenance.json"):
            c = {"artifact_revision": REV, "scope_id": "scope1", "items": c}
        write(tmp / "evidence" / evidence_set, rel, c)
    from verificador_mcp.probes.registry import HTTP_PROBES
    from verificador_mcp.config import ProbeTarget
    test_targets = [ProbeTarget.model_validate(t) for t in test_targets]
    profile = TargetProfile(
        tls_permissions={key: [f"{e['host']}:{e.get('port',443)}" for e in ref.get("M11", {}).get("endpoints", [])] for key in test_profiles},
        build_permissions={key: ["sbom-syft", "sca-grype"] for key in test_profiles},
        restore_permissions={key: [[r.get("executable",""), *r.get("args",[])] for r in [ref.get("M06",{}).get("restore_runner",{})]
                                   if isinstance(r.get("args",[]),list) and all(isinstance(a,str) for a in r.get("args",[]))] for key in test_profiles},
        http_permissions={key: {t.id: {pid: t.allowed_methods for pid in HTTP_PROBES}
                                for t in test_targets} for key in test_profiles},
        target_id="app",
        environment="isolated_test",
        test_profile_checks={key: [f"M{i:02}" for i in range(1, 13)] for key in test_profiles},
        repository_root=tmp / "app",
        reference_root=tmp / "refs",
        evidence_input_root=tmp / "evidence",
        reports_root=tmp / "out",
        platforms=list(platforms),
        active_tests_enabled=active_tests,
        test_profile_ids=list(test_profiles),
        test_targets=list(test_targets),
        runners_dir=runners_dir,
    )
    req = CheckRequest(
        target_id="app",
        scope_id="scope1",
        reference_set_id="ref1",
        evidence_set_id=evidence_set,
        mode="isolated_test" if active_tests and test_profiles else "inspect",
        test_profile_id=test_profiles[0] if test_profiles else None,
    )
    return profile, req


def envelope(check_id: str, cases: list, revision: str = REV, scope: str = "scope1", **extra) -> dict:
    d = {"envelope": "evidence-cases/1", "check_id": check_id, "artifact_revision": revision,
         "scope_id": scope, "origin": "provided_report", "cases": cases}
    d.update(extra)
    return d
