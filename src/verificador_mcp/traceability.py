"""validate_control_traceability: integridad de enlaces obligación→ficha→requisito→regla (SPEC §28.2, §31)."""
from __future__ import annotations

import json
import re
from typing import Optional

from .catalog import Catalog
from .config import TargetProfile
from .contracts import (
    ExecutionStatus,
    HumanReviewStatus,
    TechnicalResult,
    TraceabilityRequest,
)
from .point_map import TABLE
from .registry import implemented_checks
from .reporting import new_report_id, now_iso
from .runner import PolicyError, check_policy, load_reference
from .standards import canonical, check_family_references, exact_reference_states, known_identifiers as local_known

ERRORS = ("UNKNOWN_REFERENCE", "EDITION_MISMATCH", "GROUP_WITHOUT_ATOMIC_SELECTION", "WRONG_PLATFORM", "RULE_NOT_IMPLEMENTED",
          "CRITERION_MISSING", "EVIDENCE_SCOPE_MISMATCH", "MAPPING_JUSTIFICATION_PENDING")
GROUP_ID_MARKERS = ("V", "MASVS-", "MASTG", "TCASVS V")
ATOMIC_ASVS = "v5.0.0-"


def _granularity(ident: str) -> str:
    """`v5.0.0-8.2.2` es requisito; `ASVS V8`/`V8`/`MASVS-AUTH` son capítulo o grupo."""
    i = ident.strip()
    if i.startswith("v") and "-" in i and i.split("-", 1)[1].replace(".", "").isdigit() and i.count(".") >= 3:
        return "requirement"
    if i.startswith("MASTG-TEST-") or i.startswith("MASWE-"):
        return "requirement"
    if i.startswith("ISO") or re.fullmatch(r"(?:A\.)?\d+\.\d+", i):  # numeral de control ISO (5.8, 8.24, A.8.24)
        return "control"
    if re.fullmatch(r"V\d+\.\d+\.\d+", i) or re.fullmatch(r"MASVS-[A-Z]+-\d+", i):  # TCASVS V3.1.1 y MASVS-PRIVACY-1 son requisitos/controles atómicos
        return "requirement"
    return "group"


def run_traceability(profile: TargetProfile, req: TraceabilityRequest, catalog: Catalog) -> dict:
    check_policy(profile, req, None)
    started = now_iso()
    reference, _ = load_reference(profile, req.reference_set_id)
    trace_ref = reference.get("trace", {})
    pinned: dict[str, str] = trace_ref.get("pinned_editions", {})
    known: dict[str, list[str]] = trace_ref.get("known_identifiers", {})
    links_in: list[dict] = trace_ref.get("links", [])
    local = local_known()
    impl = implemented_checks()
    rules_all = {r.rule_id: r for c in impl.values() for r in c.rules}
    revision = reference.get("artifact_revision")

    findings: list[dict] = []

    def add(code: str, mapping_id: str, detail: str, status: str = "failed") -> None:
        findings.append({"error": code, "mapping_id": mapping_id, "status": status, "detail": detail})

    # 1) selección ---------------------------------------------------------
    fams = catalog.families
    if req.mapping_ids:
        for m in req.mapping_ids:
            if m not in fams:
                add("UNKNOWN_REFERENCE", m, f"mapping_id {m} inexistente en el catálogo")
    selected = [f for f in fams.values()
                if (not req.mapping_ids or f["mapping_id"] in req.mapping_ids)
                and (not req.card_ids or set(req.card_ids) & set(f["card_ids"]))]
    for cid in req.card_ids or []:
        if cid not in catalog.raw["cards"]:
            add("UNKNOWN_REFERENCE", "-", f"ficha {cid} inexistente")
    out_of_scope = sorted(set(fams) - {f["mapping_id"] for f in selected})

    # 2) integridad documental por familia --------------------------------
    per_mapping: dict[str, dict] = {}
    for f in selected:
        mid = f["mapping_id"]
        state = {"reference_integrity": "ok", "technical_verification": "rules_implemented", "human_mapping_review": "pending"}
        for chk in f["check_ids"]:
            if chk not in impl:
                add("RULE_NOT_IMPLEMENTED", mid, f"{chk} sin implementación registrada")
                state["technical_verification"] = "rule_not_implemented"
        for card in f["card_ids"]:
            if card not in catalog.raw["cards"]:
                add("UNKNOWN_REFERENCE", mid, f"ficha {card} inexistente")
        pts = [p for p in catalog.points.values() if p["card_id"] in f["card_ids"] and set(p["check_ids"]) & set(f["check_ids"])]
        no_rule = [p["point_id"] for p in pts if p["point_id"] not in TABLE]
        if no_rule:
            add("CRITERION_MISSING", mid, f"puntos sin regla/criterio: {no_rule[:5]}")
        if f.get("atomic_selection_required"):
            atomic = [l for l in links_in if l.get("mapping_id") == mid and _granularity(l.get("identifier", "")) in ("requirement", "control")]
            if not atomic:
                add("GROUP_WITHOUT_ATOMIC_SELECTION", mid, "familia/capítulo sin requisito atómico seleccionado (pendiente)", "pending")
                state["reference_integrity"] = "pending_atomic_selection"
        if f.get("mapping_validation") == "requires_human_justification":
            if not any(l.get("mapping_id") == mid and l.get("justification") for l in links_in):
                add("MAPPING_JUSTIFICATION_PENDING", mid, "correspondencia sin justificación humana aportada", "pending")
        per_mapping[mid] = state

    # 3) enlaces atómicos aportados por el operador ------------------------
    selected_ids = {f["mapping_id"] for f in selected}
    plat_filter = set(req.platforms or [])
    exact = {(r["standard"], r["identifier"]): r for r in catalog.raw["selected_exact_project_references"]}
    editions_seen: dict[str, set[str]] = {}
    resolved = pending = 0
    link_results = []
    for l in links_in:
        mid = l.get("mapping_id")
        if mid not in selected_ids:
            continue
        if plat_filter and l.get("platform") not in plat_filter:
            continue
        std, ed, ident, plat = l.get("standard", ""), l.get("edition", ""), l.get("identifier", ""), l.get("platform", "")
        res = {"mapping_id": mid, "standard": std, "identifier": ident, "platform": plat, "reference_integrity": "ok",
               "technical_verification": "not_evaluated", "human_mapping_review": "pending" if not l.get("justification") else "provided_review_unverified"}
        editions_seen.setdefault(std, set()).add(ed)
        gran = _granularity(ident)
        if gran == "group" and l.get("tested"):
            add("GROUP_WITHOUT_ATOMIC_SELECTION", mid, f"{std} {ident} es capítulo/grupo, no se trata como requisito probado")
            res["reference_integrity"] = "group_not_atomic"
        if pinned.get(std) and ed != pinned[std]:
            add("EDITION_MISMATCH", mid, f"{std} edición {ed} != {pinned[std]} fijada")
            res["reference_integrity"] = "edition_mismatch"
        kn = known.get(f"{std}:{ed}")
        if kn is None:
            kn = local.get(f"{canonical(std)}:{ed}")  # fuente local verificada (catalogs/standards); la del operador manda si la aporta
        if kn is None:
            pending += 1
            res["reference_integrity"] = "pending_source"
            add("UNKNOWN_REFERENCE", mid, f"sin fuente local para validar {std}:{ed} {ident}; validación pendiente", "pending")
        elif ident not in kn and gran != "group":
            add("UNKNOWN_REFERENCE", mid, f"{std}:{ed} no contiene {ident}")
            res["reference_integrity"] = "unknown_reference"
        else:
            resolved += 1
        ex = exact.get((std, ident))
        if ex and plat and plat not in ex["platform_profiles"]:
            add("WRONG_PLATFORM", mid, f"{ident} aplica a {ex['platform_profiles']}, no a {plat}")
            res["reference_integrity"] = "wrong_platform"
        for rid in l.get("rule_ids", []):
            if rid not in rules_all:
                add("RULE_NOT_IMPLEMENTED", mid, f"regla {rid} inexistente")
                res["technical_verification"] = "rule_not_implemented"
            else:
                res["technical_verification"] = "rules_implemented"
        if not l.get("rule_ids"):
            add("CRITERION_MISSING", mid, f"{ident} sin regla ni criterio verificable (un ID aislado no es cobertura)")
            res["technical_verification"] = "criterion_missing"
        ev = l.get("evidence") or {}
        if ev and (ev.get("artifact_revision") != revision or (plat and ev.get("surface") != plat)):
            add("EVIDENCE_SCOPE_MISMATCH", mid, f"evidencia de {ev.get('artifact_revision')}/{ev.get('surface')} no corresponde a {revision}/{plat}")
            res["technical_verification"] = "evidence_scope_mismatch"
        if not l.get("justification"):
            add("MAPPING_JUSTIFICATION_PENDING", mid, f"{ident}: correspondencia sin justificación", "pending")
        link_results.append(res)
    for std, eds in editions_seen.items():
        if len(eds) > 1:
            add("EDITION_MISMATCH", "-", f"{std} mezcla ediciones {sorted(eds)}")

    failed = [x for x in findings if x["status"] == "failed"]
    pend = [x for x in findings if x["status"] == "pending"]
    if failed:
        agg = TechnicalResult.fail
    elif pend:
        agg = TechnicalResult.review_required
    elif not selected:
        agg = TechnicalResult.inconclusive
    else:
        agg = TechnicalResult.pass_
    result = {
        "schema_version": "2.2", "report_id": new_report_id(), "target_id": req.target_id, "scope_id": req.scope_id,
        "execution_status": ExecutionStatus.completed.value, "technical_result": agg.value,
        "human_review_status": HumanReviewStatus.pending.value, "legal_conclusion": "not_determined",
        "reference_set_id": req.reference_set_id, "artifact_revision": revision,
        "selection": {"mapping_ids": sorted(selected_ids), "card_ids": req.card_ids, "platforms": req.platforms,
                      "out_of_scope_declared": out_of_scope},
        "mappings": per_mapping, "links": link_results, "findings": findings,
        "reference_text_check": check_family_references(list(catalog.families.values())),
        "official_references": [{k: r[k] for k in ("standard", "edition", "identifier", "validation_state", "level")} for r in exact_reference_states(catalog.raw["selected_exact_project_references"])],
        "coverage": {"tr_selected": len(selected), "atomic_links_resolved": resolved, "atomic_links_pending": pending,
                     "links_total": len(link_results), "rules_known": len(rules_all)},
        "limitations": ["Un enlace válido es una propiedad documental, no prueba de eficacia del control.",
                        "Las nueve filas TR no son denominador de conformidad con ISO/OWASP.",
                        "Los identificadores se validan contra el catálogo local (catalogs/standards: ASVS 5.0.0, MASVS 2.1.0, TCASVS 5.0.2) o contra los `known_identifiers` del operador; ISO y otras ediciones quedan 'pending_source'. No se usa Internet."]
                       + (["Se pidió un subconjunto: la cobertura no se extiende a las filas/fichas excluidas."] if (req.mapping_ids or req.card_ids or req.platforms) else []),
        "started_at": started, "completed_at": now_iso(),
    }
    profile.reports_root.mkdir(parents=True, exist_ok=True)
    from .reporting import publication
    with publication(profile.reports_root, result["report_id"]) as out:
        (out / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return result
