"""Ejecución de un check: política, referencias, timeout, resultado y reporte."""
from __future__ import annotations

import time
from .runtime import deadline, remaining, Expired
import re
from pathlib import Path
from typing import Optional

from .aggregation import aggregate_origin, aggregate_result, compute_coverage, validate_cases
from .control_map import CONTROL_RULES
from .catalog import Catalog
from .checks.base import SKIP_DIRS, Ctx, ValidationCheck, load_reference_file
from .inputs import merge_organization
from .config import ScopeError, TargetProfile, resolve_in_scope
from .contracts import (
    CaseStatus,
    CheckRequest,
    CheckResult,
    ExecutionStatus,
    Finding,
    HumanReviewStatus,
    Mode,
    ReasonCode,
    TechnicalResult,
)
from .redaction import redact
from .repo_digest import tree_digest
from .triage import apply_triage, open_items
from .registry import get_check
from .standards import editions as standards_editions, normativa, problems as standards_problems, refs_for_rule
from .reporting import digest_inputs, new_report_id, now_iso, sha256_bytes, write_report

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class PolicyError(ValueError):
    """La solicitud viola la política del perfil (objetivo, check, modo o ID)."""


def check_policy(profile: TargetProfile, request: CheckRequest, check_id: Optional[str]) -> None:
    if request.target_id != profile.target_id:
        raise PolicyError(f"target_id desconocido: {request.target_id!r}")
    for label, value in (
        ("scope_id", request.scope_id),
        ("reference_set_id", request.reference_set_id),
        ("evidence_set_id", request.evidence_set_id),
        ("test_profile_id", request.test_profile_id),
    ):
        if value is not None and not _ID.match(value):
            raise PolicyError(f"{label} con formato no permitido")
    if profile.report_scopes is not None and request.scope_id not in profile.report_scopes:
        raise PolicyError("alcance no autorizado para el perfil")
    if check_id and check_id not in profile.allowed_checks:
        raise PolicyError(f"{check_id} no está en allowed_checks del perfil")
    if request.mode is Mode.isolated_test:
        if profile.environment != "isolated_test":
            raise PolicyError("los ensayos requieren environment=isolated_test explícito")
        if not profile.active_tests_enabled:
            raise PolicyError("los ensayos activos no están habilitados en el perfil")
        if request.test_profile_id not in profile.test_profile_ids:
            raise PolicyError("test_profile_id no autorizado para este objetivo")
        if check_id and check_id not in profile.test_profile_checks.get(request.test_profile_id, []):
            raise PolicyError("test_profile_id no autorizado para este check")


def _load_reference_one(profile: TargetProfile, reference_set_id: str) -> tuple[dict, bytes]:
    for ext in (".json", ".yaml", ".yml"):
        try:
            p = resolve_in_scope(profile.reference_root, reference_set_id + ext)
        except ScopeError as e:
            raise PolicyError(str(e)) from None
        if p.is_file():
            return load_reference_file(p), p.read_bytes()
    raise PolicyError(f"reference_set_id {reference_set_id!r} no existe en reference_root")


def load_reference(profile: TargetProfile, reference_set_id: str) -> tuple[dict, bytes]:
    """Carga la referencia del proyecto; `extends` incorpora la base de la organización.

    El proyecto no puede redefinir valores de la organización (sólo añadir).
    """
    ref, raw = _load_reference_one(profile, reference_set_id)
    base_id = ref.get("extends") if isinstance(ref, dict) else None
    if not base_id:
        return ref, raw
    org, org_raw = _load_reference_one(profile, str(base_id))
    if org.get("extends"):
        raise PolicyError("la referencia de la organización no puede usar `extends`")
    try:
        merged = merge_organization(ref, org)
    except ValueError as e:
        raise PolicyError(str(e)) from None
    if "artifact_revision" in ref:
        merged["artifact_revision"] = ref["artifact_revision"]
    return merged, raw + b"\0" + org_raw


def evidence_dir_for(profile: TargetProfile, evidence_set_id: Optional[str]) -> Optional[Path]:
    if not evidence_set_id:
        return None
    d = resolve_in_scope(profile.evidence_input_root, evidence_set_id)
    if not d.is_dir():
        raise PolicyError(f"evidence_set_id {evidence_set_id!r} no existe")
    return d


_STATUS_LABEL = {
    CaseStatus.failed: "confirmed_technical_failure",
    CaseStatus.review_required: "candidate_requires_review",
    CaseStatus.inconclusive: "insufficient_evidence",
}


def build_findings(check: ValidationCheck, cases, catalog: Optional[Catalog]) -> list[Finding]:
    ctrl: list[str] = []
    cards: list[str] = []
    if catalog:
        for c in catalog.controls.values():
            if check.check_id in c["check_ids"]:
                ctrl.append(c["control_id"])
                cards += c.get("card_refs", [])
    cards = sorted(set(cards))
    out = []
    for c in cases:
        if c.status not in _STATUS_LABEL:
            continue
        try:
            spec = check.rule(c.rule_id)
        except KeyError:
            spec = None
        out.append(
            Finding(
                rule_id=c.rule_id,
                status=_STATUS_LABEL[c.status],
                expected=c.expected,
                observed=redact(c.observed or c.reason or ""),
                control_refs=([x for x in ctrl if c.rule_id in CONTROL_RULES.get(x, ())] or ctrl) + cards,
                standard_refs=refs_for_rule(c.rule_id),
                evidence_ids=c.evidence_ids,
                review_owner="Verificador designado" if c.status is not CaseStatus.inconclusive else None,
                recommendation=spec.recommendation if spec and spec.recommendation else None,
                reason_code=c.reason_code,
                review=c.review,
            )
        )
    return out


def run_check(
    profile: TargetProfile,
    request: CheckRequest,
    check_id: str,
    catalog: Optional[Catalog] = None,
    probe_ids: Optional[set[str]] = None,
    write: bool = True,
) -> tuple[CheckResult, list, dict]:
    started = now_iso()
    end = time.monotonic() + profile.check_timeout_s
    check_policy(profile, request, check_id)
    check = get_check(check_id)
    reference, ref_bytes = load_reference(profile, request.reference_set_id)
    ev_dir = evidence_dir_for(profile, request.evidence_set_id)
    ctx = Ctx(profile, request, check_id, reference, ev_dir, probe_ids)
    token = deadline.set(end)
    try:
        repo = tree_digest(profile.repository_root, SKIP_DIRS)
    except Expired:
        repo = dict(exists=True, partial=True, sha256=None, bytes=0, files=0)
    finally:
        deadline.reset(token)
    expected_digest = reference.get("artifact_digest") if isinstance(reference, dict) else None
    digest_state = ("missing" if not repo["exists"] else "partial" if repo["partial"]
                    else "unpinned" if expected_digest is None
                    else "match" if expected_digest == repo["sha256"] else "mismatch")
    digest_mismatch = digest_state == "mismatch"
    blocked = digest_mismatch or digest_state == "partial" or (
        digest_state == "missing" and expected_digest is not None)
    if blocked and not digest_mismatch:
        ctx.limit("La huella de la revisión no es verificable. No se acredita el resultado favorable.")
    if digest_mismatch:
        ctx.limit("El digest del repositorio examinado no coincide con `artifact_digest` de la referencia: los resultados estáticos no se atribuyen a la revisión declarada.")
    elif not expected_digest and repo["exists"]:
        ctx.limit("La referencia no fija `artifact_digest`: `artifact_revision` es declarado por el operador y no se contrastó con el contenido del snapshot.")
    if repo["partial"]:
        ctx.limit("Digest del repositorio parcial: se superó el tope de bytes leídos o hubo archivos ilegibles.")
    if ev_dir is None and any("evidence" in str(i).lower() or "exportaciones" in str(i).lower() for i in check.inputs):
        ctx.limit("No se indicó evidence_set_id: no se leyó evidencia aportada; las reglas que la requieren quedan sin evaluar.")
    status = ExecutionStatus.completed

    def _work() -> None:
        if request.mode is Mode.isolated_test:
            check.test(ctx)
        else:
            check.inspect(ctx)
        check.finalize(ctx)

    token = deadline.set(end)
    try:
        remaining()
        _work()
        remaining()
        if tree_digest(profile.repository_root, SKIP_DIRS) != repo:
            blocked = True
            digest_state = "unstable"
            ctx.limit("El repositorio cambió durante la ejecución.")
        remaining()
    except Expired:
        status = ExecutionStatus.timed_out
        ctx.limit(f"timeout total de {profile.check_timeout_s}s superado")
    except Exception as e:
        status = ExecutionStatus.failed
        ctx.limit(f"error interno del check: {type(e).__name__}: {redact(str(e))[:200]}")
    finally:
        deadline.reset(token)

    problem = validate_cases(ctx.cases)
    if problem:
        status = ExecutionStatus.failed
        ctx.limit(problem)

    cases = list(ctx.cases)
    triage_stats = None
    items, tproblem = ctx.bound_list("triage.json") if ev_dir is not None else (None, None)
    if isinstance(ctx.evidence_json("triage.json") if ev_dir is not None else None, list):
        items, tproblem = None, "se exige la envoltura {artifact_revision, scope_id, items}: una lista simple no acredita la revisión"
    if tproblem:
        ctx.limit(f"triage.json no se aplicó: {tproblem}")
    if items:
        triage_stats = apply_triage(cases, [i for i in items if isinstance(i, dict)])
        ctx.limit(f"triage.json: {triage_stats['valid']} revisión(es) vigente(s), {triage_stats['expired']} vencida(s), "
                  f"{triage_stats['invalid']} inválida(s), {triage_stats['unmatched']} sin caso coincidente. "
                  "Una revisión aportada no cambia el resultado técnico y queda sin verificar (autoría y alcance).")
    supplied = {e["evidence_id"].removeprefix("evidence:"): e["sha256"]
                for e in ctx.evidence_manifest if e["evidence_id"].startswith("evidence:")}
    pins = reference.get("evidence_digests", {})
    pinned = isinstance(pins, dict) and all(pins.get(k) == v for k, v in supplied.items())
    if not pinned:
        ctx.limit("Evidencia externa sin huellas completas verificadas contra evidence_digests.")
        if "evidence_digests" in reference:
            ctx.unbound_inputs.update(supplied)
    if ctx.incomplete_sources:
        ctx.limit(f"Cobertura parcial: {len(ctx.incomplete_sources)} entrada(s) no analizadas.")
    blocked = blocked or bool(ctx.unbound_inputs or ctx.incomplete_sources)
    coverage = compute_coverage(cases)
    if status is ExecutionStatus.completed:
        result_value = aggregate_result(cases)
        if blocked and result_value is TechnicalResult.pass_:
            result_value = TechnicalResult.inconclusive
    else:
        result_value = TechnicalResult.fail if coverage.failed else TechnicalResult.inconclusive

    # Todo método con componente S (asistido) o M (humano) deja la conclusión a una persona.
    human = (HumanReviewStatus.pending if {"S", "M"} & set(check.method.replace("+gate", "").split("+"))
             else HumanReviewStatus.not_required)
    if triage_stats and triage_stats["valid"] and human is HumanReviewStatus.pending and not open_items(cases):
        human = HumanReviewStatus.provided_review_unverified
    findings = build_findings(check, cases, catalog)
    if any(f.standard_refs for f in findings):
        ctx.limit("standard_refs: identificadores oficiales verificados en el catálogo local (catalogs/standards), pero la correspondencia regla→requisito es propuesta del implementador "
                  "(mapping_validation=requires_human_justification); un ID aislado no es cobertura.")
    for pr in standards_problems():
        ctx.limit(f"Referencias normativas: {pr}")
    result = CheckResult(
        report_id=new_report_id(),
        check_id=check_id,
        check_version=check.version,
        target_id=request.target_id,
        scope_id=request.scope_id,
        method=check.method,
        execution_status=status,
        technical_result=result_value,
        human_review_status=human,
        reference_set_id=request.reference_set_id,
        artifact_revision=ctx.artifact_revision,
        input_digest=digest_inputs(ctx.digest_parts + [("reference", ref_bytes)]),
        coverage=coverage,
        findings=findings,
        evidence_origin=aggregate_origin(cases),
        limitations=ctx.limitations,
        started_at=started,
        completed_at=now_iso(),
    )
    context = {
        "target_id": request.target_id,
        "scope_id": request.scope_id,
        "mode": request.mode.value,
        "environment": profile.environment,
        "artifact_revision": ctx.artifact_revision,
        "check_version": check.version,
        "reference_digest": sha256_bytes(ref_bytes),
        "repository_digest": repo["sha256"],
        "repository_files": repo["files"],
        "code_files_analyzed": sum(ctx._code.files.values()) if ctx._code else 0,
        "unsupported_extensions": sorted(ctx._code.unrecognized) if ctx._code else [],
        "source_hashes": {e["evidence_id"]: e["sha256"] for e in ctx.evidence_manifest
                          if e["evidence_id"].startswith("evidence:")},
        "repository_bytes": repo["bytes"],
        "repository_digest_partial": repo["partial"],
        "artifact_digest_expected": expected_digest,
        "artifact_digest_state": digest_state,
        "revision_blocked": blocked,
        "artifact_digest_match": {"match": True, "mismatch": False}.get(digest_state),
        "evidence_set_id": request.evidence_set_id,
        "normative_sources": {"law": normativa(), "standards": {k: {"commit": v["commit"], "count": v["count"]} for k, v in standards_editions().items()}},
        "rules": [r.rule_id for r in check.rules],
    }
    if profile.remediation_enabled:
        import json
        criteria = {k: v for k, v in reference.items() if k not in ("artifact_digest", "artifact_revision", "evidence_digests")}
        context["criteria_digest"] = sha256_bytes(json.dumps(criteria, sort_keys=True).encode())
        context["comparison_keys"] = ctx.rem_keys
        context["technology_by_case"] = {}
        if status is ExecutionStatus.completed and digest_state == "match":
            from .remediation.technology import capture
            snapshots = capture(ctx, cases)
            if snapshots:
                if tree_digest(profile.repository_root, SKIP_DIRS) == repo:
                    context["technology_by_case"] = snapshots
                else:
                    context["artifact_digest_state"] = "unstable"
                    context["artifact_digest_match"] = None
                    context["revision_blocked"] = True
                    result.limitations.append("La revisión cambió durante la inspección. Repetir la ejecución.")
                    if result.technical_result is TechnicalResult.pass_:
                        result.technical_result = TechnicalResult.inconclusive
    if context["artifact_digest_state"] != "match":
        result.acceptance_blockers.append("REVISION_UNVERIFIED")
    if ctx.incomplete_sources:
        result.acceptance_blockers.append("SOURCE_COVERAGE_INCOMPLETE")
    if not pinned:
        result.acceptance_blockers.append("EXTERNAL_DIGEST_UNVERIFIED")
    if not result.artifact_revision:
        result.acceptance_blockers.append("REVISION_UNDECLARED")
    if result.human_review_status is HumanReviewStatus.pending:
        result.acceptance_blockers.append("HUMAN_REVIEW_PENDING")
    if ctx.ref.get("rules_in_scope"):
        result.acceptance_blockers.append("RESTRICTED_RULE_SCOPE")
    if ctx.unbound_inputs:
        result.acceptance_blockers.append("UNBOUND_EVIDENCE")
    if status is not ExecutionStatus.completed or result.technical_result is not TechnicalResult.pass_:
        result.acceptance_blockers.append("TECHNICAL_RESULT_NOT_PASS")
    result.evidence_sufficient = not result.acceptance_blockers
    if write:
        profile.reports_root.mkdir(parents=True, exist_ok=True)
        write_report(profile.reports_root, result, cases, context, ctx.evidence_manifest, ctx.artifacts,
                     remediation=profile.remediation_enabled)
    return result, cases, context


def run_for_view(profile, request, check_id, catalog):
    """Conservar observaciones originales y aplicar validez a las copias para agregación."""
    result, cases, context = run_check(profile, request, check_id, catalog)
    blocked = context["revision_blocked"]
    status = result.execution_status
    # Las vistas vuelven a agregar los casos. La restricción debe llegar a cada vista.
    if blocked or status is not ExecutionStatus.completed:
        reason = ("No se acredita la revisión del artefacto" if blocked else "Ejecución incompleta")
        cases = [
            c.model_copy(update={"status": CaseStatus.inconclusive, "reason": reason,
                                 "observed": reason, "reason_code": ReasonCode.EVIDENCE_SCOPE_MISMATCH
                                 if blocked else ReasonCode.UNSPECIFIED})
            if c.status is CaseStatus.passed else c for c in cases
        ]
    return result, cases, context
