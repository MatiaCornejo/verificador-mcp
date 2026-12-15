"""Regenera docs/tools/*.md desde las RuleSpec reales (no se editan a mano)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from verificador_mcp.probes import IMPLEMENTED_PROBES
from verificador_mcp.registry import TOOL_BY_CHECK, implemented_checks  # noqa: E402

# Claves de referencia y archivos de evidencia que consume cada check (verificado por tests)
IO = {
    "M01": ("`M01.inventory`, `M01.data_sources`, `PII`, `M01.destinations`, `M01.allowed_permissions`, `M01.ignore_hosts`", "—  (lee OpenAPI/JSON Schema, URL/SDK y manifiestos nativos del repositorio)"),
    "M02": ("`M02.sinks[{sink_id,path,allowed,window}]`, `M02.canaries` (`SYNTH_<run>_<caso>`)", "exportaciones de sinks; `observability-cases.json` → `audit_tamper`"),
    "M03": ("`M03.datasets[{dataset_id,path}]`, `M03.required_safeguards`", "`provenance.json` + datasets"),
    "M04": ("`M04.baseline` (por algoritmo), `M04.synthetic_passwords`, `M04.delegated_idp`, `M04.exports[{export_id,path,fields?}]`", "`credentials.json` (sintéticas), exportaciones declaradas en `M04.exports` (CSV/JSON/JSONL/SQL); código del repositorio"),
    "M05": ("`M05.field_allowlist`, `M05.privacy_defaults`, `M05.age_rule`, `M05.special_profiles`, `M05.matrix`, `M05.privileged_roles`", "`authz-cases.json` → `cross_subject`, `cross_tenant`, `insufficient_role`, `field_overexposure`, `mass_assignment`, `purpose_bypass`, `stale_authorization`, `positive_control`, `defaults`, `special_profile`, `biometric`, `age_boundary`, `mfa_config`; OpenAPI del repositorio"),
    "M06": ("`M06.policy{allowed_principals,encrypted_required,retention_days_max,rto_s,rpo_s,kms_key_required,max_job_age_days,require_suppression_before_open}`, `M06.device_backup_allowed`", "`backup-cases.json` → `backup_job`, `backup_access`, `backup_policy`, `restore_test`, `loss_simulation`; manifiestos nativos"),
    "M07": ("`M07.sources`, `M07.temporal_cases`, `M07.export_fields`, `M07.deadline_rule{unit,amount,holidays}`, `M07.authorized_actor_roles`", "`rights-cases.json` → `receipt`, `identity_review`, `opposition`, `blocking`, `delivery`, `deadline`, `right_execution`, `rectification`, `portability`, `idempotency`, `request_history`"),
    "M08": ("`M08.treatments`, `M08.consent_history_editors`, `M08.catalog_required_fields`, `M08.geolocation{max_precision_m,min_interval_s,background_allowed}`", "`decisions.json`; `precondition-cases.json` → `precondition`, `positive_control`; `consent-cases.json` → `consent_sequence`, `geolocation`, `consent_history`, `atomicity`, `deferred_job`, `notice_link`, `biometric_notice`"),
    "M09": ("`M09.copy_map`, `M09.retention{days,update_moves_start,trigger,action,exceptions}`", "`erasure-cases.json` → `copy_state`, `receipt`, `control_subject`, `positive_control`, `restore`, `deferred_job`, `retention_boundary`, `idempotency`"),
    "M10": ("`M10.approved[{destination_key,fields,region,region_source}]`, `M10.ignore_hosts`, `M10.allowed_regions`; en `approved` también `role`, `contract`, `contact`, `incident_channel`, `rights_channel`, `subprocessors`, `replication_regions`, `support_access`", "`traffic-cases.json` → `outbound`, `blocking_test`, `provider_exit`, `redirect`; URL/SDK del repositorio"),
    "M11": ("`M11.endpoints`, `M11.tls_baseline{min_version}`, `M11.ca_bundle`", "`crypto-cases.json` → `key_rotation`, `decrypt_permission`, `tamper`, `tls_report`, `credential_revocation`, `env_separation`, `data_store`; secretos del repositorio"),
    "M12": ("`M12.assumptions`, `M12.sensitive_categories`, `M12.measure_control_required`, `M12.expected_artifact_digest`, `M12.blocking_severities`, `M12.max_advisory_age_days`, `M12.applicability_required_fields`", "`assessments.json`; `m12-cases.json` → `incident_signal`, `incident_record`, `human_channel`, `model_version`, `build_report`, `change_review`, `finding_retest`, `rollback_rehearsal`, `repeat_runs`, `automated_decision`, `incident_signal_definition`, `containment`, `communication_record`"),
}
LIMITS = {
    "M01": "No clasifica por nombre de campo. Código dinámico no reconocible => límite. Un campo nuevo es candidato, no clasificación jurídica.",
    "M02": "Cero coincidencias con fuentes ausentes no es aprobado. Patrón ambiguo => `review_required`. La medición activa requiere una sonda autorizada. La demo solo inspecciona la muestra.",
    "M03": "Que no se hallen patrones no prueba que sea sintético. Un hash no es anonimización.",
    "M04": "Solo cubre rutas y formatos examinados. Sin baseline => `inconclusive`. IdP delegado => se declara qué falta.",
    "M05": "Un 403 sin observación de efectos es `inconclusive`; con efectos es fallo. Una API probada no acredita workers. Sin umbral de edad aportado => `review_required`.",
    "M06": "Duración de restauración `reportada` no es `medida`. Sin baseline => `inconclusive`.",
    "M07": "No inventa plazos: sin regla aprobada el criterio queda pendiente. Respuesta enviada ≠ ejecución completa.",
    "M08": "Un campo `legal_basis` no prueba licitud. Documento presente ≠ autenticidad. Revisión humana siempre pendiente.",
    "M09": "No borra personas reales. Un recibo 'éxito' sin observación por destino no prueba supresión.",
    "M10": "No deduce país por IP/DNS. Alerta posterior = detección, no prevención.",
    "M11": "Nunca `verify=False`; rechaza metadata/link-local. La evidencia aportada de rotación, descifrado o alteración debe indicar su origen.",
    "M12": "No juzga suficiencia de EIPD ni de incidentes. Un PDF presente no acredita cumplimiento.",
}
out = ROOT / "docs" / "tools"
out.mkdir(parents=True, exist_ok=True)
impl = implemented_checks()
for cid, tool in TOOL_BY_CHECK.items():
    c = impl[cid]
    ref, ev = IO[cid]
    rows = "\n".join(
        f"| `{r.rule_id}` | {r.criterion}{' *(condicional)*' if r.optional else ''} | "
        f"{('`' + r.probe_id + '` (no disponible)') if r.probe_id and r.probe_id not in IMPLEMENTED_PROBES else (('`' + r.probe_id + '` (registrada)') if r.probe_id else '—')} |"
        for r in c.rules)
    (out / f"{tool}.md").write_text(f"""# {tool} ({cid})

Estado: **implementado** · método {c.method}

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): {ref}
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): {ev}
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
{rows}

## Límites
{LIMITS[cid]}
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
""", encoding="utf-8")
(out / "get_evidence_template.md").write_text("""# get_evidence_template

Estado: **implementado** · solo lectura · no escribe archivos ni ejecuta pruebas.

## Llamada
`target_id`, `check` (M02 y M05–M12), `scope_id`, `reference_set_id?`, `kinds?`. `scope_id` y `reference_set_id` deben cumplir el formato de ID; `check` debe estar en `allowed_checks` del perfil.

## Resultado
Por archivo de evidencia del check: la envoltura `evidence-cases/1` con un caso por `kind` (campos que el check lee, en `null`), una guía (`how`) y las reglas que alimenta. Cada caso lleva `template: true`: el verificador lo descarta mientras no se complete, así que una plantilla vacía nunca produce `pass`. Con `reference_set_id` genera un caso por combinación de `M05.matrix` y uno `mfa_config` por rol de `M05.privileged_roles`.

## Límites
Solo cubre los `kind` que el check lee (un test lo contrasta con el código). El operador ejecuta la prueba, escribe lo observado y quita `template`; el reporte queda como evidencia aportada. Formato: [../EVIDENCIA.md](../EVIDENCIA.md).
""", encoding="utf-8")
(out / "validate_priority_card.md").write_text("""# validate_priority_card

Estado: **implementado** · evalúa F01–F10 orquestando los checks M por punto.

## Llamada
Llamada común + `card_id` (F01..F10) + `point_ids?` (omitido = toda la ficha). `point_ids` ajenos a la ficha => error.

## Resultado
Por punto: `technical_result`, `human_review_status`, reglas M mapeadas, observado, límites y `subcriteria` (el predicado del punto descompuesto en criterios, cada uno con las reglas que lo evalúan, `src/verificador_mcp/point_eval.py`). Un criterio sin regla es `unsupported` en un punto de implementación (impide `pass`) y `not_covered` en un escenario de prueba (se declara, no bloquea). Puntos I (propiedades) y P (escenarios) se informan por separado en `technical_coverage`. `subset=true` si se pidió un subconjunto: no se declara la ficha completa. `distinct_cases` vs `point_case_links` evita contar evidencia compartida como pruebas independientes.

## Límites
El mapeo punto→regla es `agent_proposed` y `requirement_coverage=partial`; requiere revisión humana (`src/verificador_mcp/point_map.py`).
""", encoding="utf-8")
(out / "validate_control.md").write_text("""# validate_control

Estado: **implementado** · evalúa un control legal C01..C27 sobre las reglas mapeadas a él.

## Llamada
Llamada común + `control_id` (C01..C27).

## Resultado
Por regla mapeada: `technical_result`, origen de evidencia, observado y casos. `coverage` cuenta reglas mapeadas/ejecutadas. Una regla sin evidencia deja el control en `inconclusive`: nunca `pass`.

## Límites
El mapeo control→regla es `agent_proposed` y `requirement_coverage=partial` (`src/verificador_mcp/control_map.py`). Necesidad, proporcionalidad y licitud (`human_residual`) siguen siendo revisión humana; `legal_conclusion` es `not_determined`.
""", encoding="utf-8")
(out / "validate_surface_coverage.md").write_text("""# validate_surface_coverage

Estado: **implementado** · evalúa cada superficie WEB01..DSK10 del catálogo.

## Llamada
Llamada común + `platforms?` (web, api, mobile, desktop; deben estar en el perfil).

## Regla de conteo
Un caso aportado cuenta para una superficie sólo si declara su plataforma: `"surface": "web|api|mobile|desktop|worker"` en el caso. Un caso de API no acredita MOB*/DSK*; un caso sin `surface` no cuenta para ninguna.

## Resultado
Por superficie: `technical_result`, origen, casos ejecutados. `coverage_by_platform` cuenta superficies con/sin casos. Superficie sin casos => `inconclusive`, nunca `pass`. `standard_reference_check` comprueba que cada capítulo o requisito de ASVS/MASVS/TCASVS citado por las superficies exista en el catálogo local (`checked`, `unresolved`); un capítulo citado no es un requisito probado.

## Límites
Móvil/escritorio no tienen conector de dispositivo/OS: sólo manifiestos y evidencia aportada.
""", encoding="utf-8")
(out / "validate_control_traceability.md").write_text("""# validate_control_traceability

Estado: **implementado**.

## Llamada
Llamada común + `card_ids?`, `mapping_ids?` (TR01..TR09), `platforms?`. Lo no pedido se declara fuera de alcance.

## Entradas
Referencia `trace`: `pinned_editions`, `known_identifiers` (por `estándar:edición`), `links[{mapping_id,standard,edition,identifier,platform,rule_ids,justification,tested,evidence}]`.

## Errores
`UNKNOWN_REFERENCE`, `EDITION_MISMATCH`, `GROUP_WITHOUT_ATOMIC_SELECTION`, `WRONG_PLATFORM`, `RULE_NOT_IMPLEMENTED`, `CRITERION_MISSING`, `EVIDENCE_SCOPE_MISMATCH`, `MAPPING_JUSTIFICATION_PENDING`.

## Límites
Un enlace válido es propiedad documental, no prueba de eficacia. Los identificadores se validan contra el catálogo local `catalogs/standards/` (ASVS 5.0.0, MASVS 2.1.0, TCASVS 5.0.2, MASWE 1.0, Top 10 2025 e ISO 27001/27002/27034 como documentos del proyecto) o contra los `known_identifiers` del operador; una norma sin fuente => `pending_source` (no usa Internet ni otra edición). Un numeral ISO que el documento del proyecto no desarrolla => `unknown_reference`. ISO 27001 y 27002 permanecen distintos.

## Salida adicional
`official_references` (los IDs exactos del catálogo con su estado `official_identifier_checked`) y `reference_text_check` (las referencias en texto de las familias TR comprobadas contra las fuentes locales; `unresolved` indica lo que la fuente local no desarrolla, no un error de la familia).
""", encoding="utf-8")
(out / "list_validation_capabilities.md").write_text("""# list_validation_capabilities

Estado: **implementado**.

## Llamada
`target_id`.

## Resultado
Por check: reglas, `inspect`/`isolated_test` y sonda requerida. Por punto de ficha (112): reglas, `missing_probes`. Por superficie (40): `static_manifest_inspection_only`, `provided_evidence_only_no_device_connector` o `static_and_provided_evidence`. Consulta implemented_probes y los permisos del perfil por separado.

## Límites
No ejecuta nada. Distingue sonda ausente (falta de acceso) de regla no implementada.
""", encoding="utf-8")
print(sorted(p.name for p in out.iterdir()))
