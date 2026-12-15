"""Triage humano aportado (falsos positivos, excepciones, no aplicabilidad). SPEC §27.1, §28.1.

Una decisión humana se registra con su origen y queda `provided_review_unverified`: el MCP no valida su contenido
jurídico ni la autoría. No cambia el resultado técnico de ningún caso: un candidato revisado sigue visible con su
decisión; un fallo confirmado nunca se convierte en `pass`. Una decisión vencida, incompleta o de otra revisión
se tiene por no revisada.
"""
from __future__ import annotations

import re
from datetime import date
from typing import Any, Iterable, Optional

from .contracts import Case, CaseReview, CaseStatus

DECISIONS = ("false_positive", "accepted_exception", "not_applicable", "confirmed")
NEEDS_EXPIRY = ("accepted_exception", "not_applicable")
NEEDS_REF = ("accepted_exception", "not_applicable")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _d(value: Any) -> Optional[date]:
    try:
        return date.fromisoformat(str(value)) if _DATE.match(str(value)) else None
    except ValueError:
        return None


def evaluate_item(item: dict, today: date) -> CaseReview:
    """Valida un ítem de triage y devuelve su estado (valid | expired | invalid) con los problemas hallados."""
    problems: list[str] = []
    decision = str(item.get("decision", ""))
    if decision not in DECISIONS:
        problems.append(f"decision {decision!r} no reconocida")
    for k in ("justification", "reviewer", "date"):
        if not str(item.get(k, "")).strip():
            problems.append(f"falta {k}")
    if item.get("date") and _d(item.get("date")) is None:
        problems.append("date no es YYYY-MM-DD")
    expires = item.get("expires_on")
    if decision in NEEDS_EXPIRY and not expires:
        problems.append("falta expires_on (fecha de vencimiento/reexamen)")
    if expires and _d(expires) is None:
        problems.append("expires_on no es YYYY-MM-DD")
    if decision in NEEDS_REF and not str(item.get("decision_ref", "")).strip():
        problems.append("falta decision_ref")
    status = "invalid"
    if not problems:
        exp = _d(expires) if expires else None
        status = "expired" if exp is not None and exp < today else "valid"
    return CaseReview(
        decision=decision if decision in DECISIONS else "confirmed", reviewer=str(item.get("reviewer", "")), date=str(item.get("date", "")),
        expires_on=str(expires) if expires else None, decision_ref=str(item["decision_ref"]) if item.get("decision_ref") else None,
        justification=str(item.get("justification", "")), status=status, problems=problems,
    )


def _ref_matches(ref: Any, case: Case) -> bool:
    """`finding_ref` = {rule_id, locator}: coincide la regla y el localizador (exacto o prefijo `archivo:`)."""
    if not isinstance(ref, dict) or ref.get("rule_id") != case.rule_id:
        return False
    loc = str(ref.get("locator", ""))
    if not loc:
        return False  # sin localizador no se triagea: evitaría ocultar todos los casos de una regla
    return any(e == loc or e.startswith(loc + ":") or e.endswith("#" + loc) for e in case.evidence_ids)


def apply_triage(cases: Iterable[Case], items: list[dict], today: Optional[date] = None) -> dict:
    """Adjunta la revisión a los casos que coinciden y devuelve estadísticas. Sólo casos con algo que revisar."""
    today = today or date.today()
    stats = {"items": len(items), "matched": 0, "valid": 0, "expired": 0, "invalid": 0, "unmatched": 0}
    cases = [c for c in cases if c.status in (CaseStatus.review_required, CaseStatus.failed)]
    for it in items:
        hit = [c for c in cases if _ref_matches(it.get("finding_ref"), c)]
        if not hit:
            stats["unmatched"] += 1
            continue
        review = evaluate_item(it, today)
        for c in hit:
            c.review = review
            stats["matched"] += 1
            stats[review.status] += 1
    return stats


def open_items(cases: Iterable[Case]) -> list[Case]:
    """Casos con candidato o fallo que no tienen una revisión vigente."""
    return [c for c in cases if c.status in (CaseStatus.review_required, CaseStatus.failed) and not (c.review and c.review.status == "valid")]
