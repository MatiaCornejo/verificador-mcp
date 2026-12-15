"""validate_surface_coverage: evaluación por superficie WEB01..DSK10 usando sólo casos que declaran esa plataforma."""
from __future__ import annotations

import json

from .aggregation import aggregate_origin, aggregate_result
from .catalog import Catalog
from .config import TargetProfile
from .contracts import Case, CaseStatus, CheckRequest, EvidenceOrigin, SurfaceRequest, TechnicalResult
from .reporting import new_report_id, now_iso
from .redaction import redact, sanitize
from .runner import PolicyError, check_policy, run_for_view
from .standards import check_surface_references

NATIVE = ("mobile", "desktop")


def run_surface_coverage(profile: TargetProfile, req: SurfaceRequest, catalog: Catalog) -> dict:
    check_policy(profile, req, None)
    started = now_iso()
    platforms = req.platforms or [p for p in ("web", "api", "mobile", "desktop") if p in profile.platforms]
    bad = [p for p in platforms if p not in profile.platforms]
    if bad:
        raise PolicyError(f"plataforma(s) fuera del perfil: {bad}")
    creq = CheckRequest(**req.model_dump(exclude={"platforms"}))
    cache: dict[str, tuple[list[Case], str | None]] = {}
    sub: dict[str, str] = {}

    def cases_of(chk: str) -> tuple[list[Case], str | None]:
        if chk not in cache:
            try:
                res, cases, _ = run_for_view(profile, creq, chk, catalog)
                sub[chk] = res.report_id
                cache[chk] = (cases, None)
            except PolicyError as e:
                cache[chk] = ([], f"{chk} no ejecutado: {e}")
        return cache[chk]

    surfaces = []
    for plat in catalog.raw["platform_profiles"]:
        if plat["platform_id"] not in platforms:
            continue
        for s in plat["surfaces"]:
            sid, pid = s["surface_id"], plat["platform_id"]
            mine: list[Case] = []
            reasons: list[str] = []
            bindings = profile.surface_assertions.get(sid, {})
            pending = []
            links = {}
            for aid, rules in bindings.items():
                linked = []
                missing = not rules
                for rid, keys in rules.items():
                    chk = rid.split(".")[0]
                    if chk not in s["check_ids"] or not keys:
                        missing = True
                        continue
                    cs, err = cases_of(chk)
                    if err:
                        reasons.append(err)
                    for key in keys:
                        matches = [c for c in cs if c.surface == pid and c.rule_id == rid and c.source_case_id == key]
                        if len(matches) != 1 or matches[0].status is CaseStatus.not_executed:
                            missing = True
                        mine.extend(matches)
                        linked.extend(c.case_id for c in matches)
                links[aid] = linked
                if missing:
                    pending.append(aid)
            mine = list({c.case_id: c for c in mine}.values())
            if not mine:
                note = "; ".join(reasons) or f"sin vínculo verificable de plataforma {pid}, superficie, afirmación, regla y caso"
                if pid in NATIVE:
                    note += " (sin conector de dispositivo/OS)"
                mine = [Case(case_id=f"{sid}:none", rule_id=f"{sid}", status=CaseStatus.not_executed, expected=f"casos de {pid}",
                             origin=EvidenceOrigin.static_inspection, reason=note)]
            executed = [c for c in mine if c.status is not CaseStatus.not_executed]
            technical = aggregate_result(mine) if executed else TechnicalResult.inconclusive
            if pending and technical is TechnicalResult.pass_:
                technical = TechnicalResult.inconclusive
            surfaces.append({
                "assertions_expected": len(bindings), "assertions_pending": pending,
                "assertions_executed": len(bindings) - len(pending), "assertion_cases": links,
                "evidence_sufficient": False, "acceptance_blockers": ["MAPPING_PENDING_REVIEW"],
                "surface_id": sid, "platform": pid, "check_ids": s["check_ids"],
                "technical_result": technical.value,
                "evidence_origin": aggregate_origin(mine).value,
                "cases_executed": len(executed), "case_ids": sorted(c.case_id for c in executed)[:50],
                "observed": [redact(c.observed or c.reason or "") for c in mine if c.status is not CaseStatus.passed][:5],
            })
    by_platform = {}
    for p in platforms:
        ss = [x for x in surfaces if x["platform"] == p]
        by_platform[p] = {"surfaces": len(ss), "with_cases": sum(1 for x in ss if x["cases_executed"]),
                          "without_cases": sum(1 for x in ss if not x["cases_executed"])}
    results = {x["technical_result"] for x in surfaces}
    agg = ("fail" if "fail" in results else "review_required" if "review_required" in results
           else "inconclusive" if results & {"inconclusive", "unsupported"} or not results else "pass")
    result = {
        "schema_version": "2.2", "report_id": new_report_id(), "target_id": req.target_id, "scope_id": req.scope_id,
        "evidence_sufficient": False, "acceptance_blockers": ["MAPPING_PENDING_REVIEW"],
        "technical_result": agg, "human_review_status": "pending", "legal_conclusion": "not_determined",
        "platforms": platforms, "surfaces": surfaces, "coverage_by_platform": by_platform, "sub_reports": sub,
        "standard_reference_check": check_surface_references(catalog.raw["platform_profiles"]),
        "limitations": ["Se requiere surface_assertions y coincidencia exacta de plataforma, regla y caso; un caso de API no acredita MOB*/DSK*.",
                        "Superficie sin casos => inconclusive, nunca pass.",
                        "Las referencias a ASVS/MASVS/TCASVS de cada superficie se comprueban contra el catálogo local (capítulos y requisitos); un capítulo citado no es un requisito probado."],
        "started_at": started, "completed_at": now_iso(),
    }
    from .reporting import publication
    with publication(profile.reports_root, result["report_id"]) as out:
        (out / "result.json").write_text(json.dumps(sanitize(result), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        lines = [f"# Cobertura por superficie · {agg}", ""] + [f"- **{x['surface_id']}** ({x['platform']}) [{x['technical_result']}] casos: {x['cases_executed']}" for x in surfaces]
        (out / "report.md").write_text(redact("\n".join(lines)) + "\n", encoding="utf-8")
    return result
