"""Evaluadores propios por punto de ficha (SPEC §29).

Un evaluador lee los casos que ya produjeron las reglas M y devuelve **subcriterios** con nombre. Un punto con evaluador
solo puede ser `pass` si TODOS sus subcriterios se cumplen; un subcriterio sin material queda `inconclusive` y se nombra.
No crea evidencia ni reglas: solo exige que el predicado del punto esté cubierto por lo realmente ejecutado.
`requirement_coverage` sigue siendo `partial` y el mapeo `agent_proposed`.
"""
from __future__ import annotations

from typing import Callable, Optional, Union

from .contracts import Case, CaseStatus as S

Sub = dict  # {"criterion", "status": passed|failed|review_required|inconclusive|unsupported, "detail"}


def _ran(cases: list[Case]) -> list[Case]:
    return [c for c in cases if c.status is not S.not_executed]


def _sub(criterion: str, status: str, detail: str) -> Sub:
    return {"criterion": criterion, "status": status, "detail": detail}


def _all_passed(name: str, cases: list[Case], none_detail: str, ok_detail: str) -> Sub:
    ran = _ran(cases)
    if not ran:
        return _sub(name, "inconclusive", none_detail)
    bad = [c for c in ran if c.status is not S.passed]
    if any(c.status is S.failed for c in bad):
        return _sub(name, "failed", f"{len(bad)} de {len(ran)} caso(s) sin cumplir")
    return _sub(name, "inconclusive" if bad else "passed", f"{len(bad)} de {len(ran)} caso(s) sin concluir" if bad else ok_detail)


def f10_i04(by_rule: dict[str, list[Case]]) -> list[Sub]:
    """Ejecuciones de verificación con versión, alcance y evidencia válida (SAST/SCA/secretos/configuración)."""
    sca = _ran(by_rule.get("M12.BUILD_FINDING_REPORTED", []))
    return [
        _sub("SCA ejecutado", "passed" if sca else "inconclusive", f"{len(sca)} caso(s) de SCA" if sca else "sin SCA ejecutado ni reporte aportado"),
        _all_passed("herramienta, versión, alcance y fecha", by_rule.get("M12.BUILD_TOOL_METADATA_MISSING", []), "sin metadatos de herramienta", "metadatos completos"),
        _all_passed("base de avisos vigente", by_rule.get("M12.BUILD_ADVISORY_STALE", []), "sin fecha de base de avisos", "base dentro del límite del operador"),
        _sub("secretos", "passed" if _ran(by_rule.get("M11.EMBEDDED_SECRET", [])) else "inconclusive",
             "búsqueda de secretos ejecutada" if _ran(by_rule.get("M11.EMBEDDED_SECRET", [])) else "búsqueda de secretos no ejecutada"),
        _all_passed("SAST", by_rule.get("M12.SAST_EVIDENCE_INCOMPLETE", []), "sin reporte SAST aportado", "reporte SAST con herramienta, versión, alcance y fecha"),
    ]


def f10_i05(by_rule: dict[str, list[Case]]) -> list[Sub]:
    """Hallazgos tratados: relacionados con retest/corrección; una excepción no cumple."""
    found = _ran(by_rule.get("M12.BUILD_FINDING_REPORTED", []))
    open_ = [c for c in found if c.status is S.failed]
    retest = _ran(by_rule.get("M12.FINDING_RETEST_UNLINKED", []))
    subs = [_sub("hallazgos reportados", "passed" if found else "inconclusive", f"{len(found)} caso(s)" if found else "sin hallazgos evaluados")]
    if open_:
        subs.append(_sub("hallazgos abiertos", "failed", f"{len(open_)} caso(s) con hallazgos bloqueantes"))
    if open_ or retest:
        subs.append(_all_passed("retest vinculado a la corrección", by_rule.get("M12.FINDING_RETEST_UNLINKED", []), "hallazgos sin retest aportado", "retest vinculado"))
    return subs


def f10_i06(by_rule: dict[str, list[Case]]) -> list[Sub]:
    """Revisión y artefacto: el digest de las pruebas coincide con el examinado."""
    return [_all_passed("digest del artefacto coincide", by_rule.get("M12.BUILD_ARTIFACT_MISMATCH", []), "sin digest esperado o sin reporte de build", "coincide")]


GAP = None  # parte del predicado sin regla mapeada: nunca se da por cumplida (unsupported)
PARTIAL = "partial"  # escenario P: parte que ninguna regla mapeada distingue; se declara pero no bloquea el resultado que fijan las pruebas de aceptación del SPEC


def _criterion(name: str, rules: Optional[list[str]], by_rule: dict[str, list[Case]]) -> Sub:
    if rules == []:
        return _sub(name, "not_covered", "ninguna regla mapeada distingue esta parte del escenario; se declara y no cambia el resultado (cobertura parcial)")
    if rules is None:
        return _sub(name, "unsupported", "sin regla mapeada ni sonda para esta parte del predicado")
    ran = {r: _ran(by_rule.get(r, [])) for r in rules}
    missing = [r for r, cs in ran.items() if not cs]
    cases = [c for cs in ran.values() for c in cs]
    if any(c.status is S.failed for c in cases):
        return _sub(name, "failed", f"{sum(c.status is S.failed for c in cases)} de {len(cases)} caso(s) fallidos")
    if any(c.status is S.review_required for c in cases):
        return _sub(name, "review_required", "caso(s) a revisión humana")
    if missing:
        return _sub(name, "inconclusive", f"sin material o evidencia para {missing}")
    if any(c.status is not S.passed for c in cases):
        return _sub(name, "inconclusive", "caso(s) sin concluir")
    return _sub(name, "passed", f"{len(cases)} caso(s) cumplidos")


# punto -> [(criterio del predicado del SPEC §29, reglas del punto que lo evalúan | GAP)]. Las reglas deben estar en `point_map`.
SPECS: dict[str, list[tuple[str, Optional[list[str]]]]] = {
    "F03.I01": [("clasificación", ["M01.UNCLASSIFIED_FIELD"]), ("finalidad", ["M01.MISSING_PURPOSE"]), ("dueño", ["M01.MISSING_OWNER"]),
                ("origen, necesidad, destinatario y conservación", ["M01.INVENTORY_METADATA_INCOMPLETE"])],
    "F03.I02": [("campos no contratados no se persisten ni se exponen", ["M05.MASS_ASSIGNMENT"]), ("contrato de campos catalogado", ["M01.UNCLASSIFIED_FIELD"])],
    "F03.I03": [("valores iniciales efectivos", ["M05.DEFAULTS_PERMISSIVE"]), ("cuentas preexistentes", GAP)],
    "F03.I04": [("aviso accesible y versión coincidente con la captura", ["M08.NOTICE_VERSION_MISMATCH"]), ("aviso biométrico con los elementos del art. 16 ter", ["M08.BIOMETRIC_NOTICE_INCOMPLETE"]), ("fecha y responsable del aviso", ["M08.NOTICE_METADATA_INCOMPLETE"])],
    "F03.I05": [("canarios fuera de sinks prohibidos", ["M02.CANARY_LEAK"]), ("patrones PII/secreto fuera de sinks", ["M02.AMBIGUOUS_PATTERN"]),
                ("llamadas de logging del código", ["M02.PERSONAL_DATA_IN_LOG_CALL"]), ("datos sintéticos sin identificadores reales", ["M03.IDENTIFIERS_IN_SYNTHETIC"])],
    "F03.I06": [("campos nuevos catalogados", ["M01.UNCLASSIFIED_FIELD"]), ("destinos nuevos registrados", ["M01.UNREGISTERED_DESTINATION"]),
                ("aviso pertinente al cambio", ["M08.NOTICE_VERSION_MISMATCH"]), ("decisión referenciada para el cambio", ["M01.CHANGE_DECISION_MISSING"])],
    "F04.I01": [("tenant y propietario no manipulables desde el cliente", ["M05.CROSS_TENANT_ACCESS", "M05.MASS_ASSIGNMENT"]),
                ("restricción por fila en tablas con datos personales", ["M05.NO_ROW_LEVEL_SECURITY", "M05.PERMISSIVE_POLICY"])],
    "F04.I02": [("sin acceso ajeno ni campos de más", ["M05.CROSS_SUBJECT_ACCESS", "M05.FIELD_OVEREXPOSURE"]),
                ("sin privilegios a roles no autenticados ni almacenamiento público", ["M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "M05.PUBLIC_OBJECT_STORAGE"]),
                ("casos cubren la matriz aprobada de actor, acción y recurso", ["M05.MATRIX_NOT_COVERED"]),
                ("soporte, batch y servicios internos como superficies propias", GAP)],
    "F04.I03": [("revocación de sesión y credenciales", ["M05.STALE_AUTHORIZATION", "M11.REVOKED_CREDENTIAL_VALID"]), ("MFA exigido a roles privilegiados", ["M05.PRIVILEGED_MFA_NOT_EVIDENCED"]), ("separación de identidades", GAP)],
    "F04.I04": [("TLS y certificado", ["M11.TLS_BASELINE_FAILED", "M11.CERTIFICATE_INVALID"]), ("sin secretos embebidos", ["M11.EMBEDDED_SECRET"]),
                ("rotación de claves", ["M11.KEY_ROTATION_FAILED"]), ("separación de descifrado", ["M11.DECRYPTION_PERMISSION_EXCESSIVE"]),
                ("cifrado o seudonimización en reposo", ["M11.AT_REST_ENCRYPTION_NOT_EVIDENCED"])],
    "F04.I05": [("sin contraseña en claro ni reversible", ["M04.PLAINTEXT_PASSWORD", "M04.REVERSIBLE_PASSWORD"]),
                ("KDF, parámetros y formato", ["M04.FAST_HASH", "M04.PARAMETERS_BELOW_BASELINE", "M04.UNKNOWN_CREDENTIAL_FORMAT"]), ("rutas de migración", GAP)],
    "F04.I06": [("disponibilidad de exportaciones", ["M02.SINK_UNAVAILABLE"]), ("patrones personales en registros", ["M02.PII_IN_LOG"]),
                ("sin canarios en registros", ["M02.CANARY_LEAK"]), ("edición de registros restringida", ["M02.AUDIT_TAMPERING"]), ("correlación, decisión y alertas", GAP)],
    "F04.I07": [("copias frente a la baseline", ["M06.BACKUP_POLICY_MISMATCH"]), ("TLS frente a la baseline", ["M11.TLS_BASELINE_FAILED"]), ("exposición y parches", GAP)],
    "F05.I01": [("vencimiento calculado con la regla aportada", ["M09.RETENTION_BOUNDARY"]), ("regla completa: disparador, duración, acción y excepciones", ["M09.RETENTION_RULE_INCOMPLETE"])],
    "F05.I02": [("toda copia con estado observado", ["M09.UNACCOUNTED_COPY"]), ("sin filas huérfanas por claves foráneas", ["M09.ERASURE_ORPHAN_RISK"])],
    "F05.I03": [("tareas diferidas respetan la restricción", ["M09.DEFERRED_RESTRICTION"]), ("sin datos restringidos accesibles", ["M09.ACCESSIBLE_RESIDUAL"])],
    "F05.I04": [("no se informa éxito con pendientes", ["M09.FALSE_COMPLETION"]), ("titular de control no afectado", ["M09.CONTROL_SUBJECT_AFFECTED"]),
                ("repetir la orden no duplica efectos", ["M09.ERASURE_NOT_IDEMPOTENT"]), ("intentos y destinos registrados", GAP)],
    "F05.I05": [("subconjunto exceptuado restringido", ["M09.ACCESSIBLE_RESIDUAL"]), ("decisión y revisión de la excepción", ["M09.EXCEPTION_DECISION_MISSING"])],
    "F05.I06": [("restauración sin reactivar datos suprimidos", ["M09.REACTIVATED_AFTER_RESTORE", "M06.DELETED_DATA_RESTORED"]), ("ciclo de copias declarado", GAP)],
    "F05.I07": [("búsqueda y copias por destino", ["M09.ACCESSIBLE_RESIDUAL", "M09.UNACCOUNTED_COPY"]), ("recibos sin falsa finalización", ["M09.FALSE_COMPLETION"])],
    "F08.I01": [("destinos observados registrados", ["M01.UNREGISTERED_DESTINATION", "M10.UNREGISTERED_DESTINATION"]), ("ubicación de tratamiento documentada", ["M10.UNKNOWN_PROCESSING_LOCATION"]), ("regiones dentro de las permitidas", ["M10.REGION_OUTSIDE_ALLOWED"])],
    "F08.I02": [("campos enviados dentro del alcance", ["M10.DESTINATION_SCOPE_MISMATCH"]), ("captura opcional deshabilitada", GAP)],
    "F08.I03": [("destinos aprobados", ["M10.UNREGISTERED_DESTINATION"]), ("credencial revocada deja de servir", ["M11.REVOKED_CREDENTIAL_VALID"]),
                ("operación ajena denegada", ["M05.CROSS_TENANT_ACCESS"]), ("credenciales separadas por entorno", ["M11.ENVIRONMENT_CREDENTIALS_SHARED"])],
    "F08.I04": [("destino nuevo registrado", ["M01.UNREGISTERED_DESTINATION"]), ("ubicación de tratamiento documentada", ["M10.UNKNOWN_PROCESSING_LOCATION"]),
                ("decisión referenciada para el cambio", ["M01.CHANGE_DECISION_MISSING"]),
                ("contenido mínimo del contrato del encargado", ["M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE"]), ("efecto preventivo observado", GAP)],
    "F08.I05": [("ubicación de tratamiento documentada", ["M10.UNKNOWN_PROCESSING_LOCATION"]), ("decisiones humanas resueltas", ["M12.UNRESOLVED_HUMAN_DECISION"]),
                ("contacto y evidencia de incidentes y derechos", ["M10.PROVIDER_OVERSIGHT_INCOMPLETE"])],
    "F08.I06": [("configuración inactiva tras la baja", ["M10.CONFIG_ACTIVE_AFTER_EXIT"]), ("credenciales revocadas", ["M11.REVOKED_CREDENTIAL_VALID"]),
                ("estado real de devolución y supresión", ["M09.FALSE_COMPLETION"])],
    # --- F01, F02, F06, F07, F09 (puntos I) ---
    "F01.I01": [("tratamientos con finalidad y fundamento enlazados", ["M08.PURPOSE_REFERENCE_MISSING"]), ("decisión exigida existe", ["M08.REQUIRED_DECISION_MISSING"]),
                ("decisión corresponde al alcance", ["M08.DECISION_SCOPE_MISMATCH"]), ("campos del catálogo clasificados", ["M01.UNCLASSIFIED_FIELD"]),
                ("estado y revisión del catálogo", ["M08.CATALOG_ENTRY_INCOMPLETE"])],
    "F01.I02": [("finalidad no permitida denegada", ["M05.PURPOSE_BYPASS"]), ("sujeto ajeno sin acceso", ["M05.CROSS_SUBJECT_ACCESS"]),
                ("casos cubren la matriz de actor, acción, recurso y finalidad", ["M05.MATRIX_NOT_COVERED"])],
    "F01.I03": [("finalidad no permitida denegada", ["M05.PURPOSE_BYPASS"]), ("condición previa ausente denegada", ["M08.PRECONDITION_NOT_ENFORCED"]),
                ("rutas con seguridad declarada (las no instrumentadas son brecha)", ["M05.NO_SECURITY_DECLARED"])],
    "F01.I04": [("tareas diferidas revalidan la finalidad antes de continuar", ["M08.DEFERRED_REVALIDATION"])],
    "F01.I05": [("campo o destino nuevo registrado", ["M01.UNREGISTERED_DESTINATION", "M10.UNREGISTERED_DESTINATION"]), ("campos del cambio clasificados", ["M01.UNCLASSIFIED_FIELD"]),
                ("decisión con fecha, aprobador y revisión", ["M08.DECISION_METADATA_INCOMPLETE"]), ("decisión referenciada para el cambio", ["M01.CHANGE_DECISION_MISSING"]), ("evidencia de versión del cambio de finalidad", GAP)],
    "F02.I01": [("finalidades separadas y enlazadas", ["M08.PURPOSE_REFERENCE_MISSING"]), ("finalidad no permitida denegada", ["M05.PURPOSE_BYPASS"]),
                ("opciones no activas por defecto", ["M05.DEFAULTS_PERMISSIVE"])],
    "F02.I02": [("eventos con campos exigidos y edición restringida", ["M08.CONSENT_EVENT_FIELDS"])],
    "F02.I03": [("el retiro no se pierde entre estado y publicación", ["M08.CONSENT_PROPAGATION"]), ("transacción de estado y publicación reconocida en código", GAP)],
    "F02.I04": [("duplicados y versiones anteriores no cambian el estado", ["M08.CONSENT_ORDERING"])],
    "F02.I05": [("propagación pendiente visible si el consumidor está caído", ["M08.CONSENT_PROPAGATION"]), ("worker revalida el estado vigente", ["M08.DEFERRED_REVALIDATION"]),
                ("caché usa el estado vigente", GAP)],
    "F02.I06": [("el retiro se propaga y distingue recepción de propagación", ["M08.CONSENT_PROPAGATION"]), ("canal de retiro funcional", GAP)],
    "F06.I01": [("folio e ingreso original no cambian", ["M07.ORIGINAL_RECEIPT_CHANGED"]), ("historial de decisiones y comunicaciones", ["M07.REQUEST_HISTORY_INCOMPLETE"])],
    "F06.I02": [("casos ajenos sin datos", ["M05.CROSS_SUBJECT_ACCESS"]), ("sin datos de terceros", ["M07.THIRD_PARTY_DATA_EXPOSED"]), ("representación no aprobada", GAP)],
    "F06.I03": [("fechas y alertas de referencia según la regla versionada", ["M07.DEADLINE_CRITERION_FAILED"]),
                ("causal y actor autorizado de suspensiones, ampliaciones y rechazos", ["M07.DEADLINE_CAUSE_ACTOR_MISSING"])],
    "F06.I04": [("capacidad localizada por derecho", ["M07.RIGHT_CAPABILITY_NOT_FOUND"]), ("ejecución completa del derecho", ["M07.INCOMPLETE_RIGHT_EXECUTION"]),
                ("sin datos restringidos accesibles", ["M09.ACCESSIBLE_RESIDUAL"]), ("rectificación propagada sin reponer por eventos viejos", GAP)],
    "F06.I05": [("respuesta sin datos de terceros", ["M07.THIRD_PARTY_DATA_EXPOSED"]), ("entrega sin enlaces ajenos ni vencidos", ["M07.UNSAFE_DELIVERY"])],
    "F06.I06": [("respuesta enviada distinta de ejecución completa", ["M07.INCOMPLETE_RIGHT_EXECUTION"]), ("terceros pendientes explícitos", ["M09.FALSE_COMPLETION"])],
    "F07.I01": [("simulación prueba la recepción de la señal", ["M12.INCIDENT_SIGNAL_RECEIVED"]), ("condición, origen y receptor declarados", ["M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE"])],
    "F07.I02": [("expediente con folio, detección, versiones, asignación y fuentes", ["M12.INCIDENT_RECORD_INCOMPLETE"])],
    "F07.I03": [("decisión de contención resuelta", ["M12.UNRESOLVED_HUMAN_DECISION"]), ("preservación de antecedentes y actor/tiempo", ["M12.CONTAINMENT_EVIDENCE_INCOMPLETE"])],
    "F07.I04": [("servicios, categorías, período y encargados enlazados", ["M12.INCIDENT_RECORD_INCOMPLETE"])],
    "F07.I05": [("decisiones de comunicación resueltas", ["M12.UNRESOLVED_HUMAN_DECISION"]), ("metadatos del expediente completos", ["M12.INCIDENT_RECORD_INCOMPLETE"]),
                ("constancias de comunicación", ["M12.COMMUNICATION_RECORD_INCOMPLETE"])],
    "F07.I06": [("ensayo de recuperación coherente", ["M06.RECOVERY_DIFF"]), ("acciones, riesgo y ANF referenciados", ["M12.MISSING_MEASURE_EVIDENCE"])],
    "F09.I01": [("campos clasificados", ["M01.UNCLASSIFIED_FIELD"]), ("decisión de aplicabilidad resuelta", ["M12.UNRESOLVED_HUMAN_DECISION"]),
                ("registro de aplicabilidad completo (población, categoría, razón, aprobador)", ["M12.APPLICABILITY_RECORD_INCOMPLETE"])],
    "F09.I02": [("EIPD aportada", ["M12.REQUIRED_ASSESSMENT_MISSING"]), ("EIPD corresponde al alcance", ["M12.ASSESSMENT_SCOPE_MISMATCH"]), ("medidas y pruebas vinculadas", ["M12.MISSING_MEASURE_EVIDENCE"])],
    "F09.I03": [("sin campos de más en datos de categoría especial", ["M05.FIELD_OVEREXPOSURE"]), ("canarios fuera de sinks", ["M02.CANARY_LEAK"]),
                ("destinos dentro del alcance", ["M10.DESTINATION_SCOPE_MISMATCH"]), ("copias permitidas por perfil", GAP)],
    "F09.I04": [("fronteras de edad según la regla aportada", ["M05.AGE_RULE_VIOLATED"]), ("decisión de representación resuelta", ["M12.UNRESOLVED_HUMAN_DECISION"]),
                ("permiso del sistema operativo separado de identidad y fundamento", GAP)],
    "F09.I05": [("finalidad no permitida denegada", ["M05.PURPOSE_BYPASS"]), ("canarios fuera de sinks", ["M02.CANARY_LEAK"]),
                ("destinos dentro del alcance", ["M10.DESTINATION_SCOPE_MISMATCH"]), ("precisión, frecuencia y segundo plano", GAP)],
    "F09.I06": [("versión de modelo o regla trazable", ["M12.MODEL_VERSION_UNTRACEABLE"]), ("canal de revisión humana", ["M12.HUMAN_REVIEW_CHANNEL"]),
                ("salvaguardas del art. 8° bis", ["M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING"])],
    "F09.I07": [("campos del cambio clasificados", ["M01.UNCLASSIFIED_FIELD"]), ("metadatos de la evaluación del cambio", ["M12.ASSESSMENT_METADATA_INCOMPLETE"]),
                ("condición previa observada antes de la activación", ["M08.PRECONDITION_NOT_ENFORCED"])],
    # --- F10 (puntos I sin lógica propia; I04–I06 son funciones) ---
    "F10.I01": [("campos del cambio clasificados", ["M01.UNCLASSIFIED_FIELD"]), ("destinos del cambio registrados", ["M01.UNREGISTERED_DESTINATION"]),
                ("decisión y requisitos exigidos aportados", ["M08.REQUIRED_DECISION_MISSING"]),
                ("decisión referenciada para el cambio", ["M01.CHANGE_DECISION_MISSING"]), ("dependencias nuevas y versión normativa", GAP)],
    "F10.I02": [("evidencia de revisión del cambio crítico y de la configuración de ramas y cuentas", ["M12.CHANGE_REVIEW_EVIDENCE_MISSING"]), ("revisión corresponde al artefacto examinado", ["M12.BUILD_ARTIFACT_MISMATCH"])],
    "F10.I03": [("integridad del manifiesto", ["M03.MANIFEST_HASH_MISMATCH"]), ("procedencia conocida", ["M03.PROVENANCE_UNKNOWN"]),
                ("seudonimización diferenciada", ["M03.PSEUDONYM_AS_ANONYMOUS"]), ("credenciales separadas por entorno", ["M11.ENVIRONMENT_CREDENTIALS_SHARED"]), ("copia productiva autorizada", ["M03.PRODUCTION_COPY_UNAUTHORIZED"]),
                ("artefactos sin secretos embebidos", ["M11.EMBEDDED_SECRET"])],
    "F10.I07": [("decisiones humanas del proceso resueltas", ["M12.UNRESOLVED_HUMAN_DECISION"]), ("ejecución bajo demanda y límites MCP declarados", GAP)],
    "F10.I08": [("reversión ensayada con límites de migraciones", ["M12.ROLLBACK_EVIDENCE_INCOMPLETE"]), ("TLS vigente tras la liberación", ["M11.TLS_BASELINE_FAILED"]),
                ("jobs de respaldo exitosos", ["M06.BACKUP_JOB_FAILED"]), ("señal de incidente recibida", ["M12.INCIDENT_SIGNAL_RECEIVED"])],
}


# --- Escenarios de prueba (P): mismas reglas del punto, nombradas por sufijo (se resuelven contra `point_map`; ver `_resolve`) ---
P_SPECS: dict[str, list[tuple[str, Union[list[str], str]]]] = {
    "F01.P01": [("la operación permitida devuelve solo los campos esperados", ["FIELD_OVEREXPOSURE"]), ("la operación permitida funciona", ["POSITIVE_CONTROL"]), ("versión examinada registrada", PARTIAL)],
    "F01.P02": [("finalidad ajena o no permitida denegada sin efectos", ["PURPOSE_BYPASS"]), ("la operación permitida sigue funcionando", ["POSITIVE_CONTROL"])],
    "F01.P03": [("worker y lote pausados revalidan antes de continuar", ["DEFERRED_REVALIDATION"])],
    "F01.P04": [("destino no aprobado bloqueado antes del envío", ["UNAPPROVED_DESTINATION_NOT_BLOCKED"]), ("condición previa ausente denegada", ["PRECONDITION_NOT_ENFORCED"]), ("estado o alerta observable con el catálogo caído", PARTIAL)],
    "F02.P01": [("grant permite y retiro deniega sin reactivar", ["CONSENT_ORDERING"]), ("retiro propagado a API y worker", ["CONSENT_PROPAGATION"])],
    "F02.P02": [("evento antiguo y retiro duplicado no reactivan ni repiten efectos", ["CONSENT_ORDERING"])],
    "F02.P03": [("consumidor reiniciado aplica el estado vigente antes de usar datos y el retraso se informa", ["CONSENT_PROPAGATION"])],
    "F02.P04": [("la revocación antes del envío bloquea el efecto", ["CONSENT_PROPAGATION"]), ("barrera de prueba de concurrencia declarada", PARTIAL)],
    "F02.P05": [("el nuevo otorgamiento habilita solo la finalidad correspondiente", ["CONSENT_ORDERING"])],
    "F03.P01": [("valores iniciales efectivos en el servidor", ["DEFAULTS_PERMISSIVE"]), ("cada canal soportado", PARTIAL)],
    "F03.P02": [("campos extra no se persisten ni se devuelven", ["MASS_ASSIGNMENT"]), ("colas de mensajes", PARTIAL)],
    "F03.P03": [("canarios solo en sinks permitidos", ["CANARY_LEAK"]), ("rutas normales, de error y de exportación probadas", PARTIAL)],
    "F03.P04": [("enlace y versión del aviso concuerdan con la captura", ["NOTICE_VERSION_MISMATCH"]), ("campo nuevo sin revisión señalado", ["UNCLASSIFIED_FIELD"])],
    "F04.P01": [("titular ajeno sin acceso", ["CROSS_SUBJECT_ACCESS"]), ("tenant ajeno sin acceso", ["CROSS_TENANT_ACCESS"]), ("la operación permitida funciona", ["POSITIVE_CONTROL"]),
                ("operaciones anidadas y masivas", PARTIAL)],
    "F04.P02": [("sesión o permiso revocado no habilita acciones", ["STALE_AUTHORIZATION"]), ("atributo alterado no escala privilegios", ["MASS_ASSIGNMENT"]), ("cuentas de servicio", PARTIAL)],
    "F04.P03": [("certificado inválido rechazado", ["CERTIFICATE_INVALID"]), ("descifrado ajeno denegado", ["DECRYPTION_PERMISSION_EXCESSIVE"]),
                ("ciphertext alterado rechazado", ["CIPHERTEXT_TAMPER_ACCEPTED"]), ("la rotación conserva accesos autorizados", ["KEY_ROTATION_FAILED"])],
    "F04.P04": [("canarios fuera de los registros", ["CANARY_LEAK"]), ("cuenta sin permiso no modifica registros", ["AUDIT_TAMPERING"])],
    "F04.P05": [("la restauración no sirve datos suprimidos", ["DELETED_DATA_RESTORED"]), ("objetivo de tiempo aportado cumplido", ["RECOVERY_OBJECTIVE_MISSED"]), ("consistencia y permisos tras restaurar", PARTIAL)],
    "F05.P01": [("marcadores no accesibles para usos prohibidos", ["ACCESSIBLE_RESIDUAL"]), ("todo destino del mapa con estado", ["UNACCOUNTED_COPY"]), ("el uso permitido sigue funcionando", ["POSITIVE_CONTROL"])],
    "F05.P02": [("destino caído queda pendiente sin falso cierre", ["FALSE_COMPLETION"]), ("titular de control no afectado", ["CONTROL_SUBJECT_AFFECTED"])],
    "F05.P03": [("la exportación encolada se deniega al ejecutar", ["DEFERRED_RESTRICTION"]), ("batch y analítica soportados", PARTIAL)],
    "F05.P04": [("la restauración no reactiva datos suprimidos", ["REACTIVATED_AFTER_RESTORE"]), ("no se sirven marcadores", ["DELETED_DATA_RESTORED"]), ("estado explícito de copias por expirar", PARTIAL)],
    "F05.P05": [("subconjunto retenido restringido y no declarado borrado", ["ACCESSIBLE_RESIDUAL"]), ("subconjunto exceptuado separado", PARTIAL)],
    "F06.P01": [("identidad ajena sin datos", ["CROSS_SUBJECT_ACCESS"]), ("sin datos de terceros", ["THIRD_PARTY_DATA_EXPOSED"]), ("representación insuficiente y enlace de otro caso", PARTIAL)],
    "F06.P02": [("cada derecho produce el efecto esperado", ["INCOMPLETE_RIGHT_EXECUTION"]), ("titulares de control no afectados", ["CONTROL_SUBJECT_AFFECTED"])],
    "F06.P03": [("vencimiento coincide con fixtures temporales independientes", ["DEADLINE_CRITERION_FAILED"]), ("el ingreso original no cambia al reasignar", ["ORIGINAL_RECEIPT_CHANGED"]), ("alerta por atraso", PARTIAL)],
    "F06.P04": [("sin cierre falso con la integración caída", ["FALSE_COMPLETION"]), ("folio, ingreso y alcance conservados con pendiente visible", ["INCOMPLETE_RIGHT_EXECUTION"])],
    "F06.P05": [("entrega válida; sesión ajena y enlace vencido fallan", ["UNSAFE_DELIVERY"]), ("sin datos de terceros", ["THIRD_PARTY_DATA_EXPOSED"])],
    "F07.P01": [("recepción, folio y correlación de la señal", ["INCIDENT_SIGNAL_RECEIVED"]), ("contexto, asignación y tiempos internos medidos", PARTIAL)],
    "F07.P02": [("pérdida o alteración simulada conserva evidencia y diferencia de recuperación", ["RECOVERY_DIFF"])],
    "F07.P03": [("revisión, solicitud de antecedentes y decisión documentadas", ["UNRESOLVED_HUMAN_DECISION"])],
    "F07.P04": [("cuenta sin permiso no accede al expediente", ["CROSS_SUBJECT_ACCESS"]), ("la evidencia permite reconstruir los eventos", ["INCIDENT_RECORD_INCOMPLETE"])],
    "F07.P05": [("decisión humana, comunicación de ensayo y pendientes", ["UNRESOLVED_HUMAN_DECISION"])],
    "F08.P01": [("solo campos y finalidad del contrato técnico", ["DESTINATION_SCOPE_MISMATCH"])],
    "F08.P02": [("destino no aprobado bloqueado antes de enviar", ["UNAPPROVED_DESTINATION_NOT_BLOCKED"]), ("destino registrado", ["UNREGISTERED_DESTINATION"])],
    "F08.P03": [("la credencial anterior deja de servir tras rotación o revocación", ["REVOKED_CREDENTIAL_VALID"]), ("la cuenta de integración no ejecuta operación ajena", PARTIAL)],
    "F08.P04": [("configuración y credenciales inactivas tras la baja", ["CONFIG_ACTIVE_AFTER_EXIT"]), ("supresión con estado por copia o pendiente explícito", ["FALSE_COMPLETION"])],
    "F08.P05": [("ubicación del cambio documentada", ["UNKNOWN_PROCESSING_LOCATION"]), ("la decisión corresponde al alcance", ["DECISION_SCOPE_MISMATCH"]), ("revisión antes de la activación", PARTIAL)],
    "F09.P01": [("condición previa ausente denegada", ["PRECONDITION_NOT_ENFORCED"]), ("EIPD aportada", ["REQUIRED_ASSESSMENT_MISSING"])],
    "F09.P02": [("sin campos de más", ["FIELD_OVEREXPOSURE"]), ("marcadores fuera de logs", ["CANARY_LEAK"]), ("destinos dentro del alcance", ["DESTINATION_SCOPE_MISMATCH"]), ("permiso rechazado respetado", PARTIAL)],
    "F09.P03": [("fronteras de edad según el perfil aprobado", ["AGE_RULE_VIOLATED"])],
    "F09.P04": [("versión y explicación correctas tras el cambio de modelo", ["MODEL_VERSION_UNTRACEABLE"]), ("evidencia de revisión del cambio", PARTIAL)],
    "F09.P05": [("la solicitud de revisión llega al canal y protege el expediente", ["HUMAN_REVIEW_CHANNEL"])],
    "F10.P01": [("destino añadido registrado", ["UNREGISTERED_DESTINATION"]), ("decisión y revisión pertinentes", ["REQUIRED_DECISION_MISSING"])],
    "F10.P02": [("el artefacto examinado coincide con el revisado", ["BUILD_ARTIFACT_MISMATCH"]), ("revisión obligatoria presente", PARTIAL)],
    "F10.P03": [("secreto sintético detectado", ["EMBEDDED_SECRET"]), ("dependencia vulnerable detectada", PARTIAL)],
    "F10.P04": [("el caso negativo deniega tras la corrección", ["CROSS_TENANT_ACCESS"]), ("el caso positivo funciona", ["POSITIVE_CONTROL"]), ("mismo artefacto y contexto", PARTIAL)],
    "F10.P05": [("repeticiones identifican entradas, entorno y herramienta", ["REPEATABILITY_UNDOCUMENTED"]), ("el rollback explica los cambios irreversibles", ["ROLLBACK_EVIDENCE_INCOMPLETE"]),
                ("mismo artefacto", ["BUILD_ARTIFACT_MISMATCH"])],
}


def _resolve(point_id: str, shorts: Optional[list[str]]) -> Optional[list[str]]:
    """Nombre corto → regla completa entre las que `point_map` asigna al punto (falla al importar si no existe o es ambiguo)."""
    if shorts is None:
        return None
    if shorts == PARTIAL:
        return []
    from .point_map import point_rules

    mapped = point_rules(point_id)[1]
    out = []
    for short in shorts:
        hit = [r for r in mapped if r.split(".", 1)[1] == short]
        if len(hit) != 1:
            raise ValueError(f"{point_id}: {short!r} no identifica una regla única del punto ({hit})")
        out.append(hit[0])
    return out


SPECS.update({pid: [(name, _resolve(pid, shorts)) for name, shorts in crits] for pid, crits in P_SPECS.items()})


def _declarative(point_id: str) -> Callable[[dict[str, list[Case]]], list[Sub]]:
    return lambda by_rule: [_criterion(n, rs, by_rule) for n, rs in SPECS[point_id]]


EVALUATORS: dict[str, Callable[[dict[str, list[Case]]], list[Sub]]] = {
    **{pid: _declarative(pid) for pid in SPECS}, "F10.I04": f10_i04, "F10.I05": f10_i05, "F10.I06": f10_i06}


def evaluate_subcriteria(point_id: str, by_rule: dict[str, list[Case]]) -> Optional[list[Sub]]:
    fn = EVALUATORS.get(point_id)
    return fn(by_rule) if fn else None
