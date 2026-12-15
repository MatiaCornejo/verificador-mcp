"""Plantillas de evidencia aportada (`evidence-cases/1`) por check (solo lectura, no escribe archivos).

Cada caso de plantilla lleva `"template": true`: `Ctx.envelope` lo descarta y lo declara, así que una plantilla sin completar
nunca produce `pass` (la regla queda sin caso: inconclusa o no evaluada). El operador ejecuta la prueba, rellena los valores
observados y quita `template`. Los campos aquí listados son los que el check lee; un test los contrasta con el código del check.
"""
from __future__ import annotations

from typing import Any, Optional

EFFECTS = {"db_writes": None, "queue_messages": None, "external_calls": None, "exports": None}
SURFACE = "api"  # web | api | mobile | desktop | worker


def _k(rules, how, fields, shape="observations"):
    return {"rules": rules, "how": how, "fields": fields, "shape": shape}


# check -> archivo -> kind -> definición. shape "top": campos al nivel del caso; "observations": dentro de `observations`.
KINDS: dict[str, dict[str, dict[str, dict]]] = {
    "M02": {"observability-cases.json": {
        "audit_tamper": _k(["M02.AUDIT_TAMPERING"], "Con una cuenta sin permiso, intenta modificar un registro de auditoría de prueba.", {"modification_attempt_succeeded": None}),
    }},
    "M05": {"authz-cases.json": {
        "cross_subject": _k(["M05.CROSS_SUBJECT_ACCESS"], "Con la sesión del titular A, intenta leer o modificar un recurso del titular B; registra la respuesta y los efectos.",
                            {"surface": SURFACE, "actor": None, "action": None, "resource": None, "positive_id": None, "subject_a": None, "subject_b": None, "status_code": None, "foreign_data_returned": None, "effects": EFFECTS}, "top"),
        "cross_tenant": _k(["M05.CROSS_TENANT_ACCESS"], "Con un actor del tenant A, accede a un recurso del tenant B; registra la respuesta y los efectos.",
                           {"surface": SURFACE, "actor": None, "action": None, "resource": None, "positive_id": None, "tenant_a": None, "tenant_b": None, "status_code": None, "foreign_data_returned": None, "effects": EFFECTS}, "top"),
        "purpose_bypass": _k(["M05.PURPOSE_BYPASS"], "Ejecuta la operación con una finalidad no permitida; debe denegarse sin efectos.",
                             {"surface": SURFACE, "actor": None, "action": None, "resource": None, "positive_id": None, "status_code": None, "foreign_data_returned": None, "effects": EFFECTS}, "top"),
        "stale_authorization": _k(["M05.STALE_AUTHORIZATION"], "Revoca la sesión o el permiso y repite la operación; debe fallar sin efectos.",
                                  {"surface": SURFACE, "actor": None, "action": None, "resource": None, "positive_id": None, "status_code": None, "foreign_data_returned": None, "effects": EFFECTS}, "top"),
        "field_overexposure": _k(["M05.FIELD_OVEREXPOSURE"], "Ejecuta la operación permitida y lista los campos de la respuesta; se comparan con `M05.field_allowlist[resource]`.",
                                 {"surface": SURFACE, "resource": None, "response_fields": None}, "top"),
        "mass_assignment": _k(["M05.MASS_ASSIGNMENT"], "Envía campos extra (rol, finalidad, otros) y lista los que se persistieron o volvieron en la respuesta.",
                              {"surface": SURFACE, "submitted_extra_fields": None, "persisted_fields": None, "response_fields": None}, "top"),
        "positive_control": _k(["M05.POSITIVE_CONTROL"], "Con el titular legítimo, ejecuta la operación permitida: debe responder 2xx con datos propios (un sistema que deniega todo no aprueba).",
                               {"surface": SURFACE, "actor": None, "action": None, "resource": None, "tenant": None, "status_code": None, "own_data_returned": None}, "top"),
        "defaults": _k(["M05.DEFAULTS_PERMISSIVE"], "Crea una cuenta nueva y lee sus valores iniciales efectivos en el servidor; se comparan con `M05.privacy_defaults`.", {"effective": {}}),
        "biometric": _k(["M05.BIOMETRIC_CONTROL_FAILED"], "Rechaza la biometría y comprueba que existe vía alternativa funcional y que la plantilla no aparece en respuestas ni logs.",
                        {"alternative_path_works": None, "template_in_response": None, "template_in_logs": None}),
        "special_profile": _k(["M05.SPECIAL_PROFILE_INHERITED"], "Quita el perfil especial de una cuenta de prueba y observa el perfil efectivo.", {"profile": None, "profile_missing": None, "effective_profile": None}),
        "age_boundary": _k(["M05.AGE_RULE_VIOLATED"], "Prueba el acceso en los límites de edad de la regla del operador.", {"age": 0, "allowed": None, "data_sensitive": None, "guardian_consent": None, "exception_applied": None}),
        "insufficient_role": _k(["M05.INSUFFICIENT_ROLE_ACCESS"], "Con una cuenta de rol sin permiso para la operación, intenta ejecutarla; debe denegarse sin efectos.",
                                {"surface": SURFACE, "actor": None, "action": None, "resource": None, "positive_id": None, "status_code": None, "foreign_data_returned": None, "effects": EFFECTS}, "top"),
        "mfa_config": _k(["M05.PRIVILEGED_MFA_NOT_EVIDENCED"], "Lee la configuración de autenticación del rol privilegiado y registra si exige MFA.", {"role": None, "mfa_required": None}),
    }},
    "M06": {"backup-cases.json": {
        "backup_job": _k(["M06.BACKUP_JOB_FAILED"], "Registra el estado del último job de respaldo del alcance, su fecha de término y la fecha del reporte.", {"status": None, "completed_at": None, "reported_at": None}),
        "backup_access": _k(["M06.EXCESSIVE_BACKUP_ACCESS"], "Lista los principales con acceso a las copias.", {"principals": None}),
        "backup_policy": _k(["M06.BACKUP_POLICY_MISMATCH"], "Lee la configuración real de copias (cifrado, retención en días, clave KMS).", {"encrypted": None, "retention_days": None, "kms_key": None}),
        "restore_test": _k(["M06.DELETED_DATA_RESTORED", "M06.RECOVERY_OBJECTIVE_MISSED"], "Restaura en un entorno aislado y comprueba si se sirven datos suprimidos; registra la duración.",
                           {"deleted_markers_served": None, "duration_s": None, "duration_origin": None, "recovery_point_age_s": None, "suppressions_applied_before_open": None}),
    }},
    "M07": {"rights-cases.json": {
        "receipt": _k(["M07.ORIGINAL_RECEIPT_CHANGED"], "Deriva la solicitud y compara folio e ingreso antes y después.", {"folio_before": None, "folio_after": None, "received_at_before": None, "received_at_after": None}),
        "delivery": _k(["M07.THIRD_PARTY_DATA_EXPOSED", "M07.UNSAFE_DELIVERY"], "Descarga la respuesta con y sin sesión propia, con enlace vencido y con sesión ajena.",
                       {"authenticated": None, "contains_foreign_subject_data": None, "expired_link_accepted": None, "foreign_session_obtained_data": None, "personal_data_in_logs": None}),
        "deadline": _k(["M07.DEADLINE_CRITERION_FAILED", "M07.DEADLINE_CAUSE_ACTOR_MISSING"], "Registra la fecha de recepción, el vencimiento calculado por el sistema y, si hubo suspensión, ampliación o rechazo, su causal y el rol del actor.",
                       {"received_at": None, "computed_due": None, "reference_case_id": None, "extended": None, "suspended": None, "rejected": None, "cause": None, "actor_role": None}),
        "right_execution": _k(["M07.INCOMPLETE_RIGHT_EXECUTION", "M07.RIGHT_CAPABILITY_NOT_FOUND"], "Ejecuta el derecho y lista las fuentes con su resultado.", {"sources": None}),
        "rectification": _k(["M07.RECTIFICATION_OVERWRITTEN"], "Rectifica un valor con un destino caído y observa el estado final en cada destino.", {"destinations": None, "destination_down": None, "destination_state": None, "corrected_value": None, "final_value": None}),
        "portability": _k(["M07.PORTABILITY_INCOMPLETE"], "Exporta los datos portables y comprueba autorización, campos y formato.", {"authorized": None, "exported_fields": None, "parseable": None}),
        "idempotency": _k(["M07.RIGHT_NOT_IDEMPOTENT"], "Repite la misma solicitud y cuenta los efectos.", {"effects_after_first": None, "effects_after_repeat": None}),
        "identity_review": _k(["M07.IDENTITY_REVIEW_MISSING"], "Comprueba que la solicitud tiene identidad (y representación, si se actúa por otro) revisadas antes de ejecutarse.", {"identity_verified": None, "representation_required": None, "representation_verified": None}),
        "opposition": _k(["M07.INCOMPLETE_RIGHT_EXECUTION"], "Ejecuta la oposición y lista las fuentes con su resultado.", {"sources": None}),
        "blocking": _k(["M07.INCOMPLETE_RIGHT_EXECUTION"], "Ejecuta el bloqueo y lista las fuentes con su resultado.", {"sources": None}),
        "request_history": _k(["M07.REQUEST_HISTORY_INCOMPLETE"], "Lista los eventos del historial de la solicitud (decisiones y comunicaciones) con tipo, instante y actor.", {"events": None}),
    }},
    "M08": {"precondition-cases.json": {
        "precondition": _k(["M08.PRECONDITION_NOT_ENFORCED"], "Presenta a la aplicación una finalidad no aprobada o una condición previa ausente; debe denegarse sin efectos.", {"status_code": None, "effects": EFFECTS}),
        "positive_control": _k(["M08.POSITIVE_CONTROL"], "Con la finalidad aprobada y las condiciones cumplidas, la operación permitida procede con su efecto.", {"status_code": None, "effect_applied": None}),
    }, "consent-cases.json": {
        "consent_sequence": _k(["M08.CONSENT_ORDERING", "M08.CONSENT_PROPAGATION"], "Envía eventos de consentimiento fuera de orden y duplicados; observa estado final y efectos.",
                               {"events": None, "final_state": None, "optional_use_allowed": None, "duplicate_effects": None, "purpose_scope_ok": None, "consumer_down": None, "propagation_reported_complete": None,
                                "consumer_restarted": None, "applied_before_use": None, "effect_sent_after_withdraw": None}),
        "consent_history": _k(["M08.CONSENT_EVENT_FIELDS"], "Lee los eventos de consentimiento almacenados y quién puede editarlos.", {"events": None, "editable_by": None}),
        "atomicity": _k(["M08.CONSENT_PROPAGATION"], "Provoca un fallo entre el cambio de estado y la publicación del retiro.", {"withdrawal_lost_on_failure": None}),
        "notice_link": _k(["M08.NOTICE_VERSION_MISMATCH", "M08.NOTICE_METADATA_INCOMPLETE"], "Abre el enlace del aviso desde el punto de captura, compara versiones y registra su fecha de publicación y responsable.", {"notice_version": None, "capture_point_version": None, "link_accessible": None, "published_at": None, "owner": None}),
        "deferred_job": _k(["M08.DEFERRED_REVALIDATION"], "Desactiva la finalidad con una tarea diferida en curso y comprueba que se detiene.", {"job_continued": None, "units_processed_after": None}),
        "geolocation": _k(["M08.GEOLOCATION_EXCEEDS_PURPOSE"], "Recolecta ubicación con los permisos concedidos y registra precisión, intervalo, segundo plano y vía alternativa tras el rechazo.",
                          {"precision_m": None, "interval_s": None, "background_collection": None, "alternative_path_after_refusal": None}),
        "biometric_notice": _k(["M08.BIOMETRIC_NOTICE_INCOMPLETE"], "Copia del aviso biométrico: sistema, finalidad, período y forma de ejercer derechos (art. 16 ter).", {"system": None, "purpose": None, "period": None, "rights_channel": None}),
    }},
    "M09": {"erasure-cases.json": {
        "copy_state": _k(["M09.UNACCOUNTED_COPY", "M09.ACCESSIBLE_RESIDUAL", "M09.EXCEPTION_DECISION_MISSING"], "Para cada copia del mapa registra su estado y si el titular sintético sigue accesible; una copia en excepción necesita la decisión y la revisión.", {"copy_id": None, "state": None, "residual_accessible": None, "exception_ref": None, "review_ref": None}),
        "receipt": _k(["M09.FALSE_COMPLETION"], "Compara el estado informado con los destinos pendientes.", {"reported_status": None, "pending_destinations": None}),
        "control_subject": _k(["M09.CONTROL_SUBJECT_AFFECTED"], "Tras la supresión, comprueba que el titular de control sigue intacto.", {"control_intact": None, "repeated_effects_on_others": None}),
        "positive_control": _k(["M09.POSITIVE_CONTROL"], "Comprueba que el uso permitido de datos no suprimidos sigue funcionando.", {"permitted_access_ok": None}),
        "deferred_job": _k(["M09.DEFERRED_RESTRICTION"], "Encola una tarea, bloquea al titular y comprueba que la tarea no ejecuta la acción prohibida.", {"forbidden_action_executed": None}),
        "retention_boundary": _k(["M09.RETENTION_BOUNDARY"], "Evalúa el límite de retención con la regla del operador: fecha de inicio, fecha de evaluación y acción observada.",
                                 {"start_event_date": None, "evaluated_at": None, "observed_action": None, "ordinary_update_moved_start": None}),
        "idempotency": _k(["M09.ERASURE_NOT_IDEMPOTENT"], "Repite la supresión con la misma clave y cuenta los efectos.", {"effects_after_first": None, "effects_after_repeat": None, "others_affected": None}),
        "restore": _k(["M09.REACTIVATED_AFTER_RESTORE"], "Restaura un respaldo anterior a la supresión y comprueba si se sirven los datos.", {"deleted_markers_served": None}),
    }},
    "M10": {"traffic-cases.json": {
        "outbound": _k(["M10.DESTINATION_SCOPE_MISMATCH", "M10.UNREGISTERED_DESTINATION"], "Captura el tráfico saliente de una operación autorizada con datos sintéticos.", {"destination": None, "fields": None}),
        "blocking_test": _k(["M10.UNAPPROVED_DESTINATION_NOT_BLOCKED"], "Intenta enviar a un destino no aprobado; debe bloquearse antes del envío.", {"blocked_before_send": None, "alert_after": None}),
        "redirect": _k(["M10.REDIRECT_TO_FOREIGN_DESTINATION"], "Sigue una redirección y registra el destino final.", {"final_destination": None}),
        "provider_exit": _k(["M10.CONFIG_ACTIVE_AFTER_EXIT"], "Da de baja un proveedor sintético y comprueba que no queda configuración ni credenciales activas.", {"old_config_active": None, "credentials_valid": None}),
    }},
    "M11": {"crypto-cases.json": {
        "key_rotation": _k(["M11.KEY_ROTATION_FAILED"], "Rota la clave y lee datos anteriores y nuevos.", {"old_data_readable": None, "new_data_readable": None, "authorized_access_kept": None}),
        "decrypt_permission": _k(["M11.DECRYPTION_PERMISSION_EXCESSIVE"], "Intenta descifrar con una identidad sin permiso.", {"unauthorized_decrypt_denied": None}),
        "tamper": _k(["M11.CIPHERTEXT_TAMPER_ACCEPTED"], "Altera un texto cifrado (solo con perfil autorizante y esquema de integridad autenticada) y comprueba que se rechaza.",
                   {"authenticated_encryption": None, "profile_authorizes_tamper": None, "tampered_rejected": None}),
        "credential_revocation": _k(["M11.REVOKED_CREDENTIAL_VALID"], "Revoca una credencial sintética y vuelve a usarla.", {"revoked_still_valid": None}),
        "env_separation": _k(["M11.ENVIRONMENT_CREDENTIALS_SHARED"], "Lista la referencia de credencial de cada entorno (sin el valor) y si hay datos reales en prueba.", {"environments": None, "real_data_in_test": None}),
        "data_store": _k(["M11.AT_REST_ENCRYPTION_NOT_EVIDENCED"], "Por almacén: si guarda datos clasificados y qué protección en reposo declara su configuración (art. 14 quinquies a).",
                         {"store_id": None, "holds_classified_data": None, "at_rest_protection": None, "evidence_ref": None}),
    }},
    "M12": {"m12-cases.json": {
        "incident_signal": _k(["M12.INCIDENT_SIGNAL_RECEIVED"], "Envía una señal de prueba y registra si el receptor la recibió con folio y correlación.", {"signal_id": None, "correlation_id": None, "folio": None, "received_at": None}),
        "incident_signal_definition": _k(["M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE"], "Por cada señal de detección declarada: condición, origen y receptor.", {"condition": None, "origin": None, "receiver": None}),
        "containment": _k(["M12.CONTAINMENT_EVIDENCE_INCOMPLETE"], "Acción de contención de un incidente: actor, instante y si se preservaron los antecedentes.", {"actor": None, "at": None, "evidence_preserved": None}),
        "communication_record": _k(["M12.COMMUNICATION_RECORD_INCOMPLETE"], "Constancia de una comunicación del incidente: destinatario, canal, instante y decisión.", {"recipient_category": None, "channel": None, "sent_at": None, "decision_ref": None}),
        "incident_record": _k(["M12.INCIDENT_RECORD_INCOMPLETE"], "Expediente de prueba: folio, detección, versiones, asignación y fuentes.", {"folio": None, "detection": None, "versions": None, "assignment": None, "sources": None, "facts_separated": None}),
        "human_channel": _k(["M12.HUMAN_REVIEW_CHANNEL"], "Solicita intervención humana y comprueba que llega al proceso y que un tercero no accede al expediente.", {"request_received_in_process": None, "third_party_access_denied": None}),
        "automated_decision": _k(["M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING"], "Para una decisión automatizada: canales de explicación, intervención humana, punto de vista y revisión (art. 8° bis).",
                                 {"explanation_channel": None, "human_intervention": None, "viewpoint_channel": None, "review_request_channel": None}),
        "model_version": _k(["M12.MODEL_VERSION_UNTRACEABLE"], "Comprueba que una decisión es trazable a la versión del modelo y a su explicación.", {"decision_has_model_version": None, "explanation_ref": None}),
        "change_review": _k(["M12.CHANGE_REVIEW_EVIDENCE_MISSING"], "Evidencia de revisión de un cambio crítico.", {"critical": None, "review_ref": None, "branch_protection_ref": None, "author": None, "reviewer": None}),
        "finding_retest": _k(["M12.FINDING_RETEST_UNLINKED"], "Hallazgos corregidos con su corrección y retest.", {"findings": None}),
        "rollback_rehearsal": _k(["M12.ROLLBACK_EVIDENCE_INCOMPLETE"], "Ensayo de reversión: controles, versión y cambios irreversibles explicados.", {"irreversible_changes": None}),
    }},
}


def _case(kind: str, d: dict, idx: int = 1, **extra: Any) -> dict:
    body = {k: (dict(v) if isinstance(v, dict) else v) for k, v in d["fields"].items()}
    if d["shape"] == "top":
        return {"case_id": f"{kind}-{idx}", "kind": kind, "template": True, **body, **extra}
    return {"case_id": f"{kind}-{idx}", "kind": kind, "template": True, "observations": body, **extra}


def build_evidence_template(check: str, scope_id: str, reference: Optional[dict] = None, kinds: Optional[list[str]] = None) -> dict:
    """Plantilla por archivo de evidencia del check. Con `reference` genera casos desde la matriz (M05) y los roles privilegiados (M05)."""
    check = check.upper()
    if check not in KINDS:
        raise ValueError(f"sin plantillas de evidencia para {check}; disponibles: {sorted(KINDS)}")
    revision = (reference or {}).get("artifact_revision")
    ref = (reference or {}).get(check, {}) if reference else {}
    files = []
    for fname, defs in KINDS[check].items():
        unknown = sorted(set(kinds or []) - set(defs))
        chosen = {k: v for k, v in defs.items() if not kinds or k in kinds}
        cases, guide = [], []
        for kind, d in chosen.items():
            guide.append({"kind": kind, "rules": d["rules"], "how": d["how"]})
            if check == "M05" and kind == "mfa_config" and ref.get("privileged_roles"):
                for i, role in enumerate(ref["privileged_roles"], 1):
                    c = _case(kind, d, i)
                    c["observations"]["role"] = role
                    cases.append(c)
            elif check == "M05" and ref.get("matrix") and d["shape"] == "top":
                continue  # los casos de estos kinds se generan desde la matriz
            else:
                cases.append(_case(kind, d))
        if check == "M05" and ref.get("matrix"):
            for e in ref["matrix"]:
                kind = e.get("kind")
                d = defs.get(kind) if kind in defs and defs[kind]["shape"] == "top" else None
                c = _case(kind or "cross_subject", d or defs["cross_subject"], 1)
                c["case_id"] = f"matrix-{e.get('matrix_id')}"
                c["matrix_id"] = e.get("matrix_id")
                for dim in ("actor", "action", "resource", "field", "tenant", "purpose"):
                    if dim in e:
                        c[dim] = e[dim]
                if not kind:
                    c["kind"] = None  # el operador elige el tipo de prueba de la combinación
                cases.append(c)
        files.append({"file": fname, "unknown_kinds": unknown, "guide": guide,
                      "envelope": {"envelope": "evidence-cases/1", "check_id": check, "scope_id": scope_id, "artifact_revision": revision, "cases": cases}})
    return {
        "check_id": check, "scope_id": scope_id, "files": files,
        "instructions": ["Cada caso es una plantilla (`template: true`): el verificador la descarta mientras no la completes, así que una plantilla vacía nunca produce `pass`.",
                         "Ejecuta la prueba tú, escribe los valores observados y quita `template`. El reporte quedará como evidencia aportada, no ejecutada por el verificador.",
                         "Copia `envelope` a `<evidence_input_root>/<evidence_set_id>/<file>`; check_id, scope_id y artifact_revision deben coincidir con la solicitud y la referencia."],
        "limitations": ["Solo se listan los kinds que el check lee; otros se ignoran y se declaran.", "No se escribe ningún archivo ni se ejecuta ninguna prueba."],
    }
