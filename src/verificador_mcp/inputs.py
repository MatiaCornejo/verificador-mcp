"""Entradas que debe aportar el operador, por nivel (global/organización/proyecto).

Sólo describe formatos y reporta faltantes: nunca fija criterios. Las plantillas llevan
`null` o listas vacías; umbrales legales (edad, plazos, retención) los aporta el operador.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import SCHEMA_VERSION
from .config import CHECK_IDS, ScopeError, resolve_in_scope
from .probes import IMPLEMENTED_PROBES
from .registry import implemented_checks

ORG, PROJECT = "organization", "project"
# Sección compartida (criterios de PII del operador) que consumen estos checks; no es un check.
SHARED = ("PII",)
PII_USERS = ("M01", "M02", "M03")
LEVELS = ("global", ORG, PROJECT)
_TYPES = {"list": list, "object": dict, "string": str, "int": int, "bool": bool}


@dataclass(frozen=True)
class InputSpec:
    check: str
    path: str  # clave punteada dentro de la sección del check
    level: str
    kind: str  # list | object | string | int | bool
    description: str
    example: Any
    rules: tuple[str, ...]  # reglas que quedan sin criterio si falta
    required: bool = True


def _s(check, path, level, kind, description, example, rules, required=True):
    return InputSpec(check, path, level, kind, description, example, tuple(f"{check}.{r}" for r in rules), required)


SPECS: tuple[InputSpec, ...] = (
    _s("M01", "inventory", PROJECT, "list", "Campos de datos personales de la app: component, operation, direction, field_path, type, classification, purpose, owner.", [], ("UNCLASSIFIED_FIELD", "MISSING_PURPOSE", "MISSING_OWNER", "FIELD_REMOVED", "FIELD_TYPE_CHANGED")),
    _s("M01", "inventory_required_fields", ORG, "list", "Metadatos que debe consignar cada campo del inventario además de los básicos (p. ej. origin, necessity, recipient, retention); los fija el operador.", [], ("INVENTORY_METADATA_INCOMPLETE",), False),
    _s("M01", "destinations", PROJECT, "list", "Destinos de datos conocidos: destination_key, purpose, owner.", [], ("UNREGISTERED_DESTINATION",)),
    _s("M01", "ignore_hosts", PROJECT, "list", "Hosts que no son destinos de datos (p. ej. localhost).", [], ("UNREGISTERED_DESTINATION",), False),
    _s("M01", "allowed_permissions", PROJECT, "list", "Permisos nativos aprobados (móvil/escritorio).", [], ("UNREGISTERED_PERMISSION",), False),
    _s("M01", "data_sources", PROJECT, "list", "Exportaciones/datasets a explorar en busca de PII (CSV, JSON, JSONL, SQL), en el conjunto de evidencia: source_id, path.", [], ("PII_UNCATALOGED",), False),
    _s("M02", "canaries", PROJECT, "list", "Valores canario sintéticos (patrón SYNTH_...) sembrados en la prueba.", [], ("CANARY_LEAK", "AMBIGUOUS_PATTERN")),
    _s("M02", "log_object_names", ORG, "list", "Nombres de variables que suelen contener un registro completo (row, payload, body…); si se omite se usa una lista genérica que el reporte declara.", [], ("PERSONAL_DATA_IN_LOG_CALL",), False),
    _s("M02", "sinks", PROJECT, "list", "Destinos de logs/telemetría a revisar: sink_id, path, allowed y window opcional {from, to} ISO-8601 (ventana de ingestión).", [], ("CANARY_LEAK", "SINK_UNAVAILABLE", "AUDIT_TAMPERING")),
    _s("M03", "datasets", PROJECT, "list", "Datasets de prueba: dataset_id, path.", [], ("MANIFEST_HASH_MISMATCH", "PROVENANCE_UNKNOWN", "IDENTIFIERS_IN_SYNTHETIC")),
    _s("M03", "required_safeguards", ORG, "list", "Salvaguardas exigidas a datasets no sintéticos (p. ej. encrypted).", [], ("PRODUCTION_COPY_UNAUTHORIZED", "PSEUDONYM_AS_ANONYMOUS")),
    _s("M04", "baseline", ORG, "object", "Mínimos de KDF: argon2 {m_min,t_min,p_min}, bcrypt {cost_min}.", {"argon2": {"m_min": None, "t_min": None, "p_min": None}, "bcrypt": {"cost_min": None}}, ("PARAMETERS_BELOW_BASELINE", "FAST_HASH")),
    _s("M04", "delegated_idp", PROJECT, "string", "IdP al que se delega la autenticación, si aplica.", None, ("PLAINTEXT_PASSWORD",), False),
    _s("M04", "synthetic_passwords", PROJECT, "object", "Contraseñas sintéticas de prueba y su identificador.", {}, ("PLAINTEXT_PASSWORD", "REVERSIBLE_PASSWORD", "SALT_REUSE"), False),
    _s("M04", "exports", PROJECT, "list", "Exportaciones de cuentas (CSV, JSON, JSONL, SQL) en la evidencia: export_id, path y fields opcional (rutas de campos de credencial; por defecto se infieren por nombre).", [], ("PLAINTEXT_PASSWORD", "FAST_HASH", "PARAMETERS_BELOW_BASELINE", "UNKNOWN_CREDENTIAL_FORMAT"), False),
    _s("M02", "probe_cases", PROJECT, "list", "Casos de sonda (`seed-canary-routes`, `audit-probe`): case_id, probe, kind, steps, observe, vars. El verificador los ejecuta contra `probe_target` (ver GUIA §9).", [], ("CANARY_LEAK", "AUDIT_TAMPERING"), False),
    _s("M02", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, ("CANARY_LEAK",), False),
    _s("M05", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M05", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M05", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M06", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M06", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M06", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M07", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M07", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M07", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M08", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M08", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M08", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M09", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M09", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M09", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M10", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M10", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M10", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M11", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M11", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M11", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M12", "probe_cases", PROJECT, "list", "Casos de sonda HTTP: case_id, probe, kind, steps, observe, vars opcional. El verificador los ejecuta contra `probe_target` en modo isolated_test (ver GUIA §9).", [], (), False),
    _s("M12", "probe_target", PROJECT, "string", "Id del objetivo de ensayo (`test_targets` del perfil) al que apuntan los casos de sonda.", None, (), False),
    _s("M12", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos {db_writes, queue_messages, external_calls, exports}: {path, as?}. Sin él los efectos no se observan.", None, (), False),
    _s("M02", "probe_observer", PROJECT, "object", "GET que devuelve los contadores de efectos; opcional para los casos de siembra.", None, (), False),
    _s("M06", "restore_runner", PROJECT, "object", "Procedimiento de restauración de prueba fijado por el operador: {executable (nombre en runners_dir), args [textos], timeout_s?}. Sonda restore-test.", None, ("DELETED_DATA_RESTORED", "RECOVERY_OBJECTIVE_MISSED"), False),
    _s("M05", "deny_codes", PROJECT, "object", "Código HTTP esperado por acción y clase de denegación.", {}, (), False),
    _s("M05", "field_allowlist", PROJECT, "object", "Campos permitidos por recurso/rol: {recurso: [campos]}.", {}, ("FIELD_OVEREXPOSURE",)),
    _s("M05", "auth_markers", ORG, "list", "Subcadenas (sin distinguir mayúsculas) que identifican decoradores, dependencias o middleware de autenticación/autorización en rutas de código; si se omite se usa una lista genérica que el reporte declara.", [], ("NO_SECURITY_DECLARED",), False),
    _s("M05", "public_routes", PROJECT, "list", "Expresiones regulares de rutas públicas por diseño (p. ej. salud, documentación) que no se reportan sin autenticación.", [], ("NO_SECURITY_DECLARED",), False),
    _s("M05", "schema_sources", PROJECT, "list", "Archivos SQL (esquema/migraciones) en la evidencia, en orden de aplicación: source_id, path y dialect opcional (postgresql|mysql|sqlite|sqlserver). Sin él se usan los .sql de M01.data_sources.", [], ("NO_ROW_LEVEL_SECURITY", "PERMISSIVE_POLICY", "UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "PUBLIC_OBJECT_STORAGE"), False),
    _s("M05", "unauthenticated_roles", PROJECT, "list", "Roles de base de datos sin autenticación, además de PUBLIC (los fija su plataforma de datos para accesos anónimos).", [], ("UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE",), False),
    _s("M05", "privileged_roles", PROJECT, "list", "Roles privilegiados que deben exigir MFA (los fija el operador). Cada uno necesita un caso `mfa_config` en authz-cases.json: role, mfa_required.", [], ("PRIVILEGED_MFA_NOT_EVIDENCED",), False),
    _s("M05", "matrix", PROJECT, "list", "Combinaciones a cubrir: matrix_id y dimensiones actor/action/resource/field/tenant/purpose.", [], ("MATRIX_NOT_COVERED",), False),
    _s("M05", "privacy_defaults", PROJECT, "object", "Valores por defecto de privacidad esperados.", {}, ("DEFAULTS_PERMISSIVE",), False),
    _s("M05", "special_profiles", ORG, "list", "Perfiles especiales declarados por el operador (p. ej. menores).", [], ("SPECIAL_PROFILE_INHERITED",), False),
    _s("M05", "age_rule", ORG, "object", "Regla de edad del operador: {min_age, exceptions, sensitive_guardian_below opcional: bajo esa edad los datos sensibles exigen consentimiento de representante}. No se inventa.", {"min_age": None, "exceptions": []}, ("AGE_RULE_VIOLATED",), False),
    _s("M06", "policy.allowed_principals", PROJECT, "list", "Principales autorizados a acceder a backups.", [], ("EXCESSIVE_BACKUP_ACCESS",)),
    _s("M06", "policy.encrypted_required", ORG, "bool", "Si los backups deben estar cifrados.", None, ("BACKUP_POLICY_MISMATCH",)),
    _s("M06", "policy.retention_days_max", ORG, "int", "Retención máxima de backups en días.", None, ("BACKUP_POLICY_MISMATCH",)),
    _s("M06", "policy.rto_s", ORG, "int", "Objetivo de recuperación (RTO) en segundos.", None, ("RECOVERY_OBJECTIVE_MISSED",)),
    _s("M06", "policy.kms_key_required", PROJECT, "string", "Clave KMS/identificador de clave que deben usar las copias; el caso `backup_policy` la informa en `kms_key`.", None, ("BACKUP_POLICY_MISMATCH",), False),
    _s("M06", "policy.max_job_age_days", ORG, "int", "Antigüedad máxima del último respaldo exitoso, en días (se compara `completed_at` con `reported_at` del caso).", None, ("BACKUP_JOB_FAILED",), False),
    _s("M06", "policy.require_suppression_before_open", ORG, "bool", "Si debe comprobarse que las supresiones/bloqueos se aplican antes de abrir el entorno restaurado (`suppressions_applied_before_open`).", None, ("DELETED_DATA_RESTORED",), False),
    _s("M06", "policy.rpo_s", ORG, "int", "Objetivo de punto de recuperación (RPO) en segundos (se compara con `recovery_point_age_s` del ensayo de restauración).", None, ("RECOVERY_OBJECTIVE_MISSED",), False),
    _s("M06", "device_backup_allowed", PROJECT, "bool", "Si el respaldo en el dispositivo está permitido.", None, ("DEVICE_BACKUP_ENABLED",), False),
    _s("M07", "sources", PROJECT, "list", "Fuentes de datos dentro del alcance de los derechos.", [], ("INCOMPLETE_RIGHT_EXECUTION",)),
    _s("M07", "right_routes", PROJECT, "list", "Derechos que la aplicación debe atender por una ruta: {right, method opcional, path_regex}. Qué derechos y qué rutas los fija el operador.", [], ("RIGHT_CAPABILITY_NOT_FOUND",), False),
    _s("M07", "export_fields", PROJECT, "list", "Campos que debe contener una exportación/portabilidad.", [], ("PORTABILITY_INCOMPLETE",), False),
    _s("M07", "deadline_rule", ORG, "object", "Regla de plazo del operador: {amount, unit (calendar_days|business_days), holidays [YYYY-MM-DD], extension opcional {amount, unit} aplicable una sola vez}.", {"amount": None, "unit": None, "holidays": []}, ("DEADLINE_CRITERION_FAILED",), False),
    _s("M07", "temporal_cases", ORG, "list", "Casos temporales aprobados por Privacidad: case_id, expected_due.", [], ("DEADLINE_CRITERION_FAILED",), False),
    _s("M08", "treatments", PROJECT, "list", "Tratamientos y su finalidad.", [], ("PURPOSE_REFERENCE_MISSING", "REQUIRED_DECISION_MISSING", "DECISION_SCOPE_MISMATCH")),
    _s("M08", "consent_history_editors", PROJECT, "list", "Roles autorizados a editar el historial de consentimiento.", [], ("CONSENT_EVENT_FIELDS",), False),
    _s("M08", "geolocation", ORG, "object", "Límites de geolocalización: {max_precision_m, min_interval_s}.", {"max_precision_m": None, "min_interval_s": None}, ("GEOLOCATION_EXCEEDS_PURPOSE",), False),
    _s("M09", "copy_map", PROJECT, "list", "Copias del dato (BD, caché, índice, backup): copy_id y ubicación.", [], ("UNACCOUNTED_COPY", "ACCESSIBLE_RESIDUAL")),
    _s("M09", "schema_sources", PROJECT, "list", "Archivos SQL (esquema/migraciones) en la evidencia, en orden de aplicación: source_id, path y dialect opcional. Sin él se usan los .sql de M01.data_sources.", [], ("ERASURE_ORPHAN_RISK",), False),
    _s("M09", "subject_tables", PROJECT, "list", "Tablas que representan al titular (p. ej. la de usuarios): al borrarlas se calcula qué datos personales sobreviven por claves foráneas.", [], ("ERASURE_ORPHAN_RISK",), False),
    _s("M09", "retention", ORG, "object", "Regla de retención del operador: {days, update_moves_start?, trigger, action, exceptions} (disparador, duración, acción y excepciones; `exceptions` puede ser una lista vacía declarada).", {"days": None}, ("RETENTION_BOUNDARY", "RETENTION_RULE_INCOMPLETE"), False),
    _s("M10", "approved", PROJECT, "list", "Destinos de procesamiento aprobados.", [], ("UNREGISTERED_DESTINATION", "DESTINATION_SCOPE_MISMATCH", "UNAPPROVED_DESTINATION_NOT_BLOCKED")),
    _s("M07", "authorized_actor_roles", ORG, "list", "Roles autorizados para suspender, ampliar o rechazar un plazo de derechos; los fija el operador.", [], ("DEADLINE_CAUSE_ACTOR_MISSING",), False),
    _s("M08", "catalog_required_fields", ORG, "list", "Campos que debe consignar cada tratamiento del catálogo (p. ej. status, reviewed_at); los fija el operador.", [], ("CATALOG_ENTRY_INCOMPLETE",), False),
    _s("M10", "allowed_regions", ORG, "list", "Regiones de tratamiento permitidas por el operador (mismo vocabulario que `region` en `approved`). En `approved` pueden declararse además `replication_regions`, `support_access` y `subprocessors` (lista de {name, region}).", [], ("REGION_OUTSIDE_ALLOWED",), False),
    _s("M10", "ignore_hosts", PROJECT, "list", "Hosts excluidos del análisis de destinos.", [], ("UNREGISTERED_DESTINATION",), False),
    _s("M10", "sdk_table", ORG, "object", "Paquetes/SDK conocidos y el destino de datos que implican: {paquete: destino o [destinos]}. Una dependencia es un indicio, no tráfico observado.", {}, ("UNREGISTERED_DESTINATION",), False),
    _s("M11", "tls_baseline", ORG, "object", "Línea base TLS del operador: {min_version, ...}.", {"min_version": None}, ("TLS_BASELINE_FAILED",)),
    _s("M11", "endpoints", PROJECT, "list", "Endpoints a los que se aplica la sonda tls-handshake.", [], ("TLS_BASELINE_FAILED", "CERTIFICATE_INVALID"), False),
    _s("M11", "ca_bundle", PROJECT, "string", "Ruta relativa a reference_root de la CA propia, si aplica.", None, ("CERTIFICATE_INVALID",), False),
    _s("M12", "assumptions", PROJECT, "list", "Supuestos/evaluaciones exigidas para el proyecto.", [], ("REQUIRED_ASSESSMENT_MISSING",)),
    _s("M12", "applicability_required_fields", ORG, "list", "Campos que debe consignar cada supuesto de aplicabilidad (p. ej. role, population, data_category, decision_reason, approver); los fija el operador.", [], ("APPLICABILITY_RECORD_INCOMPLETE",), False),
    _s("M12", "measure_control_required", ORG, "bool", "Si cada medida de `assessments.json` debe referenciar un control del catálogo (`control_id`, C01–C27) para completar la cadena supuesto → medida → control.", None, ("MISSING_MEASURE_EVIDENCE",), False),
    _s("M12", "sensitive_categories", ORG, "list", "Categorías de datos sensibles que define el operador (p. ej. salud, biometría, menores, geolocalización, perfilamiento); un supuesto con `category` en la lista declarado no exigible va a revisión reforzada.", [], ("SENSITIVE_CATEGORY_NOT_ASSESSED",), False),
    _s("M12", "expected_artifact_digest", PROJECT, "string", "Digest del artefacto de build examinado (sha256). Para el snapshot completo, el `repository_digest` de context.json de cualquier reporte.", None, ("BUILD_ARTIFACT_MISMATCH",), False),
    _s("M12", "max_advisory_age_days", ORG, "int", "Antigüedad máxima aceptada de la base de avisos SCA.", None, ("BUILD_ADVISORY_STALE",), False),
    _s("M12", "blocking_severities", ORG, "list", "Severidades que bloquean (p. ej. critical, high).", [], ("BUILD_FINDING_REPORTED",), False),
 InputSpec("PII", "patterns", ORG, "object", "Patrones de PII: {TIPO: {regex, validator (rut_cl_modulo11|luhn|tarjeta_credito|ipv4_valido; omitir si no aplica), confidence (baja|media|alta), context_keywords opcional}}.", {}, ("M01.PII_UNCATALOGED", "M02.PII_IN_LOG", "M03.IDENTIFIERS_IN_SYNTHETIC"), False),
    InputSpec("PII", "field_keywords", ORG, "list", "Palabras clave de nombre de campo que indican dato personal o sensible: keyword, pii_type, confidence.", [], ("M01.PII_UNCATALOGED",), False),
    InputSpec("PII", "allowlist", ORG, "object", "Falsos positivos conocidos: {TIPO: [regex que descarta el valor completo]}.", {}, ("M01.PII_UNCATALOGED", "M02.PII_IN_LOG", "M03.IDENTIFIERS_IN_SYNTHETIC"), False),
)

# Archivos de evidencia (viven en evidence_input_root/<evidence_set_id>/); formato en docs/EVIDENCIA.md
EVIDENCE_FILES: dict[str, tuple[str, ...]] = {
    "M02": ("observability-cases.json",), "M03": ("provenance.json",), "M04": ("credentials.json",),
    "M05": ("authz-cases.json",), "M06": ("backup-cases.json",), "M07": ("rights-cases.json",),
    "M08": ("decisions.json", "precondition-cases.json", "consent-cases.json"),
    "M09": ("erasure-cases.json",), "M10": ("traffic-cases.json",), "M11": ("crypto-cases.json",),
    "M12": ("assessments.json", "m12-cases.json"),
}
BOUND_LIST_FILES = {"provenance.json", "decisions.json", "credentials.json", "triage.json"}


def _checks(checks: Optional[list[str]]) -> list[str]:
    sel = list(checks) if checks else list(CHECK_IDS)
    bad = [c for c in sel if c not in CHECK_IDS]
    if bad:
        raise ValueError(f"checks desconocidos: {bad}")
    return sel


def _sections(checks: Optional[list[str]]) -> list[str]:
    """Checks seleccionados más las secciones compartidas que les corresponden."""
    sel = _checks(checks)
    return sel + (list(SHARED) if not checks or set(PII_USERS) & set(sel) else [])


def _set(doc: dict, dotted: str, value: Any) -> None:
    *head, last = dotted.split(".")
    for k in head:
        doc = doc.setdefault(k, {})
    doc[last] = value


def _get(doc: Any, dotted: str) -> tuple[bool, Any]:
    for k in dotted.split("."):
        if not isinstance(doc, dict) or k not in doc:
            return False, None
        doc = doc[k]
    return True, doc


def _complete(v: Any) -> bool:
    """Dentro de un objeto sólo `null` o texto vacío es pendiente; una lista vacía es un valor válido."""
    if v is None or v == "":
        return False
    if isinstance(v, dict):
        return all(_complete(x) for x in v.values())
    return True


def _filled(v: Any) -> bool:
    """Un valor cuenta como aportado si no es null/vacío y no deja campos internos sin completar."""
    if v is None or v == "" or v == [] or v == {}:
        return False
    return _complete(v)


def build_global_policy() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "level": "global",
        "note": "Lo fija el verificador; no varía por organización ni proyecto.",
        "aggregation_priority": ["fail", "review_required", "inconclusive/unsupported", "pass"],
        "rules": [
            "Falta de evidencia, capacidad, baseline o acceso => inconclusive/unsupported, nunca pass.",
            "Cero casos nunca aprueba; planned = executed + not_executed.",
            "legal_conclusion siempre not_determined; technical_result separado de human_review_status.",
            "Reporte aportado no equivale a prueba ejecutada (evidence_origin).",
            "Los criterios los fija el operador (reference), no el repo examinado.",
            "Una regla opcional sin material deja el control en inconclusive.",
        ],
        "implemented_probes": sorted(IMPLEMENTED_PROBES),
        "checks": CHECK_IDS,
        "evidence_files": {c: list(f) for c, f in EVIDENCE_FILES.items()},
        "wrapped_lists": {"files": sorted(BOUND_LIST_FILES), "format": {"artifact_revision": "", "scope_id": "", "items": []}},
    }


def build_template(level: str, checks: Optional[list[str]] = None) -> dict:
    """Plantilla a completar por el operador. Sin umbrales: todo null o vacío."""
    if level == "global":
        return build_global_policy()
    if level not in (ORG, PROJECT):
        raise ValueError(f"level inválido: {level!r}")
    sel = _sections(checks)
    doc: dict[str, Any] = {}
    fields = []
    if level == PROJECT:
        doc["artifact_revision"] = None
        doc["artifact_digest"] = None
        doc["extends"] = None
    for s in SPECS:
        if s.level != level or s.check not in sel:
            continue
        _set(doc.setdefault(s.check, {}), s.path, copy.deepcopy(s.example))
        fields.append({"check": s.check, "path": s.path, "kind": s.kind, "required": s.required,
                       "description": s.description, "rules": list(s.rules)})
    out: dict[str, Any] = {"level": level, "schema_version": SCHEMA_VERSION, "template": doc, "fields": fields}
    if level == PROJECT:
        out["evidence_files"] = {c: list(EVIDENCE_FILES.get(c, ())) for c in sel}
        out["notes"] = ["`extends` apunta al reference_set_id de la organización; el proyecto no puede redefinir sus valores.",
                        "Las listas provenance/decisions/credentials/triage se aportan con {artifact_revision, scope_id, items}.",
                        "`artifact_digest` (opcional): sha256 del snapshot examinado; está en context.json de cada reporte (repository_digest).",
                        "`triage.json` (opcional) registra la revisión humana de candidatos y fallos; ver docs/EVIDENCIA.md."]
    else:
        out["notes"] = ["Guardar como <reference_root>/<id>.json. Los valores los fija el operador; no se inventan umbrales legales."]
    return out


def _read_ref(reference_root: Path, set_id: str) -> Optional[dict]:
    for ext in (".json", ".yaml", ".yml"):
        try:
            p = resolve_in_scope(reference_root, set_id + ext)
        except ScopeError as e:
            raise ValueError(str(e)) from None
        if p.is_file():
            from .checks.base import load_reference_file

            doc = load_reference_file(p)
            return doc if isinstance(doc, dict) else None
    return None


def merge_organization(project: dict, org: dict) -> dict:
    """Fusiona org (base) con proyecto. Redefinir un valor de la organización es un error."""
    conflicts: list[str] = []

    def walk(base: Any, over: Any, path: str):
        if isinstance(base, dict) and isinstance(over, dict):
            out = dict(base)
            for k, v in over.items():
                out[k] = walk(base[k], v, f"{path}.{k}" if path else k) if k in base else v
            return out
        if base != over and _filled(base):
            conflicts.append(path)
        return base

    org_body = {k: v for k, v in org.items() if k not in ("extends", "artifact_revision", "artifact_digest")}
    proj_body = {k: v for k, v in project.items() if k != "extends"}
    merged = walk(org_body, proj_body, "")
    if conflicts:
        raise ValueError(f"el proyecto redefine valores de la organización: {sorted(conflicts)}")
    return merged


def validate_input_doc(level: str, doc: Any, checks: Optional[list[str]] = None) -> dict:
    """Valida forma de un archivo ya completado: claves desconocidas, tipos, pendientes y nivel."""
    sel = _sections(checks)
    problems: list[dict] = []
    pending: list[dict] = []
    if not isinstance(doc, dict):
        return {"level": level, "valid": False, "problems": [{"path": "", "problem": "se espera un objeto JSON/YAML"}], "pending": []}
    own = {(s.check, s.path): s for s in SPECS if s.level == level}
    other = {(s.check, s.path): s for s in SPECS if s.level != level}
    allowed_top = {"artifact_revision", "artifact_digest", "extends"} if level == PROJECT else set()
    for top in doc:
        if top in allowed_top:
            continue
        if top not in CHECK_IDS and top not in SHARED:
            problems.append({"path": top, "problem": "clave desconocida"})
    if level == PROJECT and not doc.get("artifact_revision"):
        pending.append({"path": "artifact_revision", "why": "sin revisión no se acredita la evidencia aportada"})
    for check in sel:
        section = doc.get(check)
        if section is None:
            for (c, p), s in own.items():
                if c == check and s.required:
                    pending.append({"path": f"{c}.{p}", "why": f"sin definir; reglas afectadas: {list(s.rules)}"})
            continue
        if not isinstance(section, dict):
            problems.append({"path": check, "problem": "se espera un objeto"})
            continue
        known = {p for (c, p) in list(own) + list(other) if c == check}
        known_roots = {p.split(".")[0] for p in known} | {"ignore_hosts"}
        for k in section:
            if k not in known_roots:
                problems.append({"path": f"{check}.{k}", "problem": "clave desconocida"})
        for (c, p), s in own.items():
            if c != check:
                continue
            ok, val = _get(section, p)
            if not ok or not _filled(val):
                if s.required or ok:
                    pending.append({"path": f"{c}.{p}", "why": "sin completar" if ok else f"sin definir; reglas afectadas: {list(s.rules)}"})
                continue
            if not isinstance(val, _TYPES[s.kind]) or (s.kind == "int" and isinstance(val, bool)):
                problems.append({"path": f"{c}.{p}", "problem": f"se espera {s.kind}"})
        for (c, p), s in other.items():
            if c == check and _get(section, p)[0] and _filled(_get(section, p)[1]):
                problems.append({"path": f"{c}.{p}", "problem": f"corresponde al nivel {s.level}, no a {level}"})
    return {"level": level, "valid": not problems, "problems": problems, "pending": pending}


def validate_input_file(reference_root: Path, level: str, set_id: str, checks: Optional[list[str]] = None) -> dict:
    if level not in (ORG, PROJECT):
        raise ValueError("level debe ser organization o project")
    doc = _read_ref(reference_root, set_id)
    if doc is None:
        raise ValueError(f"{set_id!r} no existe en reference_root")
    return {"set_id": set_id, **validate_input_doc(level, doc, checks)}


def plan_verification(profile, reference_set_id: str, evidence_set_id: Optional[str], checks: Optional[list[str]] = None) -> dict:
    """Qué falta por check antes de ejecutar: referencias por nivel, evidencia y sondas."""
    sel = [c for c in _checks(checks) if c in profile.allowed_checks]
    project = _read_ref(profile.reference_root, reference_set_id)
    if project is None:
        raise ValueError(f"reference_set_id {reference_set_id!r} no existe en reference_root")
    org_id = project.get("extends")
    org = None
    if org_id:
        org = _read_ref(profile.reference_root, str(org_id))
        if org is None:
            raise ValueError(f"extends {org_id!r} no existe en reference_root")
    merged = merge_organization(project, org) if org is not None else {k: v for k, v in project.items() if k != "extends"}
    impl = implemented_checks()
    ev_dir = None
    if evidence_set_id:
        try:
            d = resolve_in_scope(profile.evidence_input_root, evidence_set_id)
            ev_dir = d if d.is_dir() else None
        except ScopeError:
            ev_dir = None
    out_checks = []
    for cid in sel:
        missing = []
        affected: set[str] = set()
        for s in SPECS:
            if s.check != cid and not (s.check in SHARED and cid in PII_USERS):
                continue
            ok, val = _get(merged.get(s.check, {}), s.path)
            if ok and _filled(val):
                continue
            missing.append({"path": f"{s.check}.{s.path}", "level": s.level, "required": s.required, "rules": list(s.rules), "description": s.description})
            affected.update(r for r in s.rules if r.startswith(f"{cid}."))
        ev_files = []
        for f in EVIDENCE_FILES.get(cid, ()):
            ev_files.append({"file": f, "present": bool(ev_dir and (ev_dir / f).is_file())})
        probes = sorted({r.probe_id for r in impl[cid].rules if r.probe_id and r.probe_id not in IMPLEMENTED_PROBES}) if cid in impl else []
        status = "ready" if not any(m["required"] for m in missing) and all(e["present"] for e in ev_files) else "incomplete"
        out_checks.append({"check_id": cid, "status": status, "missing_references": missing,
                           "rules_without_criterion": sorted(affected), "evidence_files": ev_files, "probes_not_available": probes})
    return {
        "schema_version": SCHEMA_VERSION, "target_id": profile.target_id, "reference_set_id": reference_set_id,
        "organization_set_id": org_id, "artifact_revision": merged.get("artifact_revision"), "checks": out_checks,
        "notes": ["Plan informativo: no ejecuta checks ni emite resultado técnico.",
                  "Referencia o evidencia ausente deja las reglas en inconclusive/review_required, nunca en pass."],
    }
