"""Agregación de casos a cobertura y resultado técnico (SPEC §8.3)."""
from __future__ import annotations

from typing import Iterable, Optional

from .contracts import (
    Case,
    CaseStatus,
    Coverage,
    EvidenceOrigin,
    TechnicalResult,
)


def compute_coverage(cases: Iterable[Case]) -> Coverage:
    """Los contadores salen de los casos reales; `planned = executed + not_executed`."""
    cov = Coverage()
    for c in cases:
        if c.status is CaseStatus.not_executed:
            cov.not_executed += 1
            continue
        cov.executed += 1
        if c.status is CaseStatus.passed:
            cov.passed += 1
        elif c.status is CaseStatus.failed:
            cov.failed += 1
        elif c.status is CaseStatus.review_required:
            cov.review_required += 1
        else:
            cov.inconclusive += 1
    cov.planned = cov.executed + cov.not_executed
    return cov


def aggregate_result(
    cases: Iterable[Case],
    *,
    unsupported: bool = False,
    documented_not_applicable: bool = False,
) -> TechnicalResult:
    """Prioridad: fail > review_required > inconclusive/unsupported > pass.

    `pass` exige cubrir todos los casos planificados; cero casos nunca aprueba.
    """
    cases = list(cases)
    if documented_not_applicable and not cases:
        return TechnicalResult.not_applicable_documented
    cov = compute_coverage(cases)
    if cov.failed:
        return TechnicalResult.fail
    if cov.review_required:
        return TechnicalResult.review_required
    if cov.planned == 0:
        return TechnicalResult.unsupported if unsupported else TechnicalResult.inconclusive
    if cov.inconclusive or cov.not_executed:
        return TechnicalResult.unsupported if unsupported else TechnicalResult.inconclusive
    return TechnicalResult.pass_


def aggregate_origin(cases: Iterable[Case]) -> EvidenceOrigin:
    origins = {c.origin for c in cases if c.status is not CaseStatus.not_executed}
    if not origins:
        return EvidenceOrigin.static_inspection
    if len(origins) == 1:
        return next(iter(origins))
    return EvidenceOrigin.mixed


def validate_cases(cases: Iterable[Case]) -> Optional[str]:
    """Devuelve un mensaje si algún caso no_ejecutado carece de razón."""
    for c in cases:
        if c.status is CaseStatus.not_executed and not c.reason:
            return f"el caso {c.case_id} no ejecutado exige `reason`"
    return None
