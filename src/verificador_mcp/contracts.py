"""Modelos de entrada/salida comunes (SPEC §8, §28)."""
from __future__ import annotations

from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import SCHEMA_VERSION


class Strict(BaseModel):
    """Los campos extra son un error (SPEC §8.1)."""

    model_config = ConfigDict(extra="forbid")


class Mode(str, Enum):
    inspect = "inspect"
    isolated_test = "isolated_test"


class ExecutionStatus(str, Enum):
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"
    timed_out = "timed_out"


class TechnicalResult(str, Enum):
    pass_ = "pass"
    fail = "fail"
    review_required = "review_required"
    inconclusive = "inconclusive"
    unsupported = "unsupported"
    not_applicable_documented = "not_applicable_documented"


class CaseStatus(str, Enum):
    """Estado de un caso individual. `not_executed` no cuenta como ejecutado."""

    passed = "passed"
    failed = "failed"
    review_required = "review_required"
    inconclusive = "inconclusive"
    not_executed = "not_executed"


class EvidenceOrigin(str, Enum):
    executed_by_verifier = "executed_by_verifier"
    provided_report = "provided_report"
    static_inspection = "static_inspection"
    mixed = "mixed"


class ReasonCode(str, Enum):
    """Motivo estandarizado de un caso sin conclusión (SPEC §36.1). `reason` conserva el texto libre."""

    EVIDENCE_NOT_PROVIDED = "EVIDENCE_NOT_PROVIDED"        # el operador no aportó la evidencia o el archivo
    REFERENCE_MISSING = "REFERENCE_MISSING"                # falta criterio, baseline o referencia del operador
    TARGET_ACCESS_MISSING = "TARGET_ACCESS_MISSING"        # el adaptador existe pero no hubo acceso al objetivo real
    CAPABILITY_NOT_IMPLEMENTED = "CAPABILITY_NOT_IMPLEMENTED"  # sonda o lector inexistente en el producto
    EVIDENCE_SCOPE_MISMATCH = "EVIDENCE_SCOPE_MISMATCH"    # otra revisión, alcance o formato inválido
    UNSPECIFIED = "UNSPECIFIED"


_REASON_PATTERNS: tuple[tuple[str, "ReasonCode"], ...] = (
    (r"distinto|formato inv|otra revisi|no fija artifact_revision|artefacto", ReasonCode.EVIDENCE_SCOPE_MISMATCH),
    (r"sonda .*no registrada|no implementad|sin lector|soporte", ReasonCode.CAPABILITY_NOT_IMPLEMENTED),
    (r"sin acceso|sin objetivo|handshake|conexi", ReasonCode.TARGET_ACCESS_MISSING),
    (r"baseline|sin umbral|sin regla|sin criterios|sin referencia|sin campos de credencial|sin kdf|versión desconocida|sin fecha", ReasonCode.REFERENCE_MISSING),
    (r"no aportad|ausente|sin observaci|sin eventos|sin respuesta|exportaci|sin entradas|sin material|sin canarios|fuente|dataset|documento|"
     r"entradas vac|repositorio vac|sin evidencia|evidencia|combinaci|repeticiones|copias sin|metadatos|fechas|sink", ReasonCode.EVIDENCE_NOT_PROVIDED),
)


def infer_reason_code(reason: Optional[str]) -> Optional[ReasonCode]:
    """Clasifica el texto libre de `reason` en un código estándar; sin texto no hay código."""
    import re

    if not reason:
        return None
    low = reason.lower()
    for pat, code in _REASON_PATTERNS:
        if re.search(pat, low):
            return code
    return ReasonCode.UNSPECIFIED


class HumanReviewStatus(str, Enum):
    not_required = "not_required"
    pending = "pending"
    provided_review_unverified = "provided_review_unverified"
    provided_review_verified = "provided_review_verified"


class CheckRequest(Strict):
    target_id: str = Field(min_length=1)
    scope_id: str = Field(min_length=1)
    mode: Mode = Mode.inspect
    reference_set_id: str = Field(min_length=1)
    evidence_set_id: Optional[str] = None
    test_profile_id: Optional[str] = None

    @model_validator(mode="after")
    def _test_profile_required(self) -> "CheckRequest":
        if self.mode is Mode.isolated_test and not self.test_profile_id:
            raise ValueError("test_profile_id es obligatorio en mode=isolated_test")
        return self


class CardRequest(CheckRequest):
    card_id: str = Field(pattern=r"^F(0[1-9]|10)$")
    point_ids: Optional[list[str]] = None


class ControlRequest(CheckRequest):
    control_id: str = Field(pattern=r"^C(0[1-9]|1[0-9]|2[0-7])$")


class SurfaceRequest(CheckRequest):
    platforms: Optional[list[Literal["web", "api", "mobile", "desktop"]]] = None


class TraceabilityRequest(CheckRequest):
    card_ids: Optional[list[str]] = None
    mapping_ids: Optional[list[str]] = None
    platforms: Optional[list[Literal["web", "api", "mobile", "desktop"]]] = None


class CaseReview(Strict):
    """Decisión humana aportada sobre un caso (triage). No valida contenido jurídico ni autoría."""

    decision: Literal["false_positive", "accepted_exception", "not_applicable", "confirmed"]
    reviewer: str = ""
    date: str = ""
    expires_on: Optional[str] = None
    decision_ref: Optional[str] = None
    justification: str = ""
    status: Literal["valid", "expired", "invalid"]
    problems: list[str] = Field(default_factory=list)
    human_review_status: Literal["provided_review_unverified"] = "provided_review_unverified"


class Case(Strict):
    """Un caso real ejecutado o no ejecutado. Los contadores se derivan de aquí."""

    case_id: str
    rule_id: str
    status: CaseStatus
    expected: str
    observed: str = ""
    origin: EvidenceOrigin
    evidence_ids: list[str] = Field(default_factory=list)
    reason: Optional[str] = None  # obligatorio si status == not_executed
    reason_code: Optional[ReasonCode] = None  # clasificación estándar de `reason` (SPEC §36.1)
    review: Optional[CaseReview] = None  # triage humano aportado (nunca cambia `status`)
    source_case_id: Optional[str] = None
    surface: Optional[Literal["web", "api", "mobile", "desktop", "worker"]] = None  # declarada por el caso aportado


class Finding(Strict):
    rule_id: str
    status: str
    expected: str
    observed: str
    control_refs: list[str] = Field(default_factory=list)
    standard_refs: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    review_owner: Optional[str] = None
    recommendation: Optional[str] = None
    reason_code: Optional[ReasonCode] = None
    review: Optional[CaseReview] = None


class Coverage(Strict):
    planned: int = 0
    executed: int = 0
    passed: int = 0
    failed: int = 0
    review_required: int = 0
    inconclusive: int = 0
    not_executed: int = 0


class CheckResult(Strict):
    evidence_sufficient: bool = False
    acceptance_blockers: list[str] = Field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    report_id: str
    check_id: str
    check_version: str
    target_id: str
    scope_id: str
    method: str
    execution_status: ExecutionStatus
    technical_result: TechnicalResult
    human_review_status: HumanReviewStatus = HumanReviewStatus.pending
    legal_conclusion: Literal["not_determined"] = "not_determined"
    reference_set_id: str
    artifact_revision: Optional[str] = None
    input_digest: Optional[str] = None
    coverage: Coverage
    findings: list[Finding] = Field(default_factory=list)
    evidence_origin: EvidenceOrigin
    limitations: list[str] = Field(default_factory=list)
    started_at: str
    completed_at: str


class PointResult(Strict):
    evidence_sufficient: bool = False
    acceptance_blockers: list[str] = Field(default_factory=list)
    point_id: str
    source_kind: str  # implementation_property | test_scenario
    executor_family_id: str
    technical_result: TechnicalResult
    human_review_status: HumanReviewStatus
    rule_ids: list[str]
    expected: str
    observed: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    evidence_origin: EvidenceOrigin
    case_ids: list[str] = Field(default_factory=list)
    human_residual: str = ""
    subcriteria: list[dict] = Field(default_factory=list)  # evaluador propio del punto (point_eval); vacío si el punto solo usa reglas
    requirement_coverage: Literal["partial"] = "partial"
    mapping_state: Literal["agent_proposed"] = "agent_proposed"


class ControlRuleResult(Strict):
    rule_id: str
    technical_result: TechnicalResult
    evidence_origin: EvidenceOrigin
    observed: list[str] = Field(default_factory=list)
    case_ids: list[str] = Field(default_factory=list)


class ControlResult(Strict):
    evidence_sufficient: bool = False
    acceptance_blockers: list[str] = Field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    report_id: str
    control_id: str
    target_id: str
    scope_id: str
    execution_status: ExecutionStatus
    technical_result: TechnicalResult
    human_review_status: HumanReviewStatus = HumanReviewStatus.pending
    legal_conclusion: Literal["not_determined"] = "not_determined"
    reference_set_id: str
    artifact_revision: Optional[str] = None
    check_ids: list[str]
    rule_results: list[ControlRuleResult]
    optional_rules_without_material: list[str] = Field(default_factory=list)  # reglas condicionales sin material: no cuentan, pero se listan
    coverage: dict
    human_residual: str = ""
    manual_view: dict = Field(default_factory=dict)  # forma del Manual (control, checks, example_finding, ...)
    sub_reports: dict[str, str]
    limitations: list[str] = Field(default_factory=list)
    requirement_coverage: Literal["partial"] = "partial"
    mapping_state: Literal["agent_proposed"] = "agent_proposed"
    started_at: str
    completed_at: str


class CardResult(Strict):
    evidence_sufficient: bool = False
    acceptance_blockers: list[str] = Field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    report_id: str
    card_id: str
    target_id: str
    scope_id: str
    execution_status: ExecutionStatus
    technical_result: TechnicalResult
    human_review_status: HumanReviewStatus = HumanReviewStatus.pending
    legal_conclusion: Literal["not_determined"] = "not_determined"
    reference_set_id: str
    artifact_revision: Optional[str] = None
    selected_points: list[str]
    subset: bool
    point_results: list[PointResult]
    technical_coverage: dict
    human_review_items: list[dict]
    traceability: list[dict]
    sub_reports: dict[str, str]
    distinct_cases: int
    point_case_links: int
    limitations: list[str] = Field(default_factory=list)
    started_at: str
    completed_at: str
