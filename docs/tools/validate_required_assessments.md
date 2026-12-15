# validate_required_assessments (M12)

Estado: **implementado** · método M

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M12.assumptions`, `M12.sensitive_categories`, `M12.measure_control_required`, `M12.expected_artifact_digest`, `M12.blocking_severities`, `M12.max_advisory_age_days`, `M12.applicability_required_fields`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `assessments.json`; `m12-cases.json` → `incident_signal`, `incident_record`, `human_channel`, `model_version`, `build_report`, `change_review`, `finding_retest`, `rollback_rehearsal`, `repeat_runs`, `automated_decision`, `incident_signal_definition`, `containment`, `communication_record`
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M12.REQUIRED_ASSESSMENT_MISSING` | Existe la evaluación para todo supuesto declarado exigible. | — |
| `M12.ASSESSMENT_SCOPE_MISMATCH` | El alcance de la evaluación corresponde al del supuesto. | — |
| `M12.ASSESSMENT_METADATA_INCOMPLETE` | La evaluación consigna versión, fecha y aprobador. | — |
| `M12.MISSING_MEASURE_EVIDENCE` | Cada medida tiene un ensayo/evidencia aportado y resoluble. | — |
| `M12.UNRESOLVED_HUMAN_DECISION` | La aplicabilidad de cada supuesto tiene decisión humana referenciada. | — |
| `M12.APPLICABILITY_RECORD_INCOMPLETE` | Cada supuesto de aplicabilidad consigna los campos que fija el operador (p. ej. rol, población, categoría de datos, razón, aprobador). *(condicional)* | — |
| `M12.SENSITIVE_CATEGORY_NOT_ASSESSED` | Un supuesto de una categoría sensible definida por el operador (salud, biometría, menores, geolocalización, perfilamiento…) no se declara no exigible sin revisión reforzada. *(condicional)* | — |
| `M12.DOCUMENT_DIGEST_MISMATCH` | El documento aportado coincide con su digest declarado. *(condicional)* | — |
| `M12.INCIDENT_SIGNAL_RECEIVED` | La señal de prueba fue recibida con folio y correlación (no sólo configurada). *(condicional)* | `incident-probe` (registrada) |
| `M12.INCIDENT_RECORD_INCOMPLETE` | El expediente conserva folio, detección, versiones, asignación, fuentes y separa hechos de estimaciones. *(condicional)* | — |
| `M12.HUMAN_REVIEW_CHANNEL` | La solicitud de intervención humana llega al proceso y terceros no acceden al expediente. *(condicional)* | — |
| `M12.MODEL_VERSION_UNTRACEABLE` | Cada decisión automatizada es trazable a versión de modelo y explicación. *(condicional)* | — |
| `M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING` | Toda decisión automatizada con efectos significativos ofrece explicación, intervención humana, expresar el punto de vista y solicitar revisión. *(condicional)* | — |
| `M12.SAST_EVIDENCE_INCOMPLETE` | El reporte SAST aportado indica herramienta, versión, alcance y fecha. *(condicional)* | — |
| `M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE` | Toda señal declarada tiene condición, origen y receptor. *(condicional)* | — |
| `M12.CONTAINMENT_EVIDENCE_INCOMPLETE` | Toda contención preserva antecedentes y registra actor e instante. *(condicional)* | — |
| `M12.COMMUNICATION_RECORD_INCOMPLETE` | Toda comunicación del incidente consigna destinatario, canal, instante y decisión. *(condicional)* | — |
| `M12.BUILD_ARTIFACT_MISMATCH` | El reporte de build/escaneo corresponde al artefacto examinado. *(condicional)* | `sbom-syft` (registrada) |
| `M12.BUILD_TOOL_METADATA_MISSING` | El reporte indica herramienta, versión, alcance y fecha. *(condicional)* | `sbom-syft` (registrada) |
| `M12.BUILD_ADVISORY_STALE` | El reporte SCA indica la fecha de su base de avisos y no es antigua. *(condicional)* | `sca-grype` (registrada) |
| `M12.BUILD_FINDING_REPORTED` | El reporte no contiene hallazgos de severidad bloqueante. *(condicional)* | `sca-grype` (registrada) |
| `M12.CHANGE_REVIEW_EVIDENCE_MISSING` | Todo cambio crítico tiene evidencia de revisión y de configuración de ramas/cuentas. *(condicional)* | — |
| `M12.FINDING_RETEST_UNLINKED` | Cada hallazgo corregido enlaza corrección y retest; una excepción no se presenta como cumplimiento. *(condicional)* | — |
| `M12.ROLLBACK_EVIDENCE_INCOMPLETE` | El ensayo de operación/reversión identifica controles, versión y cambios irreversibles explicados. *(condicional)* | — |
| `M12.REPEATABILITY_UNDOCUMENTED` | Las repeticiones identifican entradas, entorno y herramienta y no difieren con los mismos insumos. *(condicional)* | — |

## Límites
No juzga suficiencia de EIPD ni de incidentes. Un PDF presente no acredita cumplimiento.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
