# validate_purpose_prerequisites (M08)

Estado: **implementado** · método M+gate

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M08.treatments`, `M08.consent_history_editors`, `M08.catalog_required_fields`, `M08.geolocation{max_precision_m,min_interval_s,background_allowed}`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `decisions.json`; `precondition-cases.json` → `precondition`, `positive_control`; `consent-cases.json` → `consent_sequence`, `geolocation`, `consent_history`, `atomicity`, `deferred_job`, `notice_link`, `biometric_notice`
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M08.PURPOSE_REFERENCE_MISSING` | Todo tratamiento enlaza una finalidad y una referencia de fundamento. | — |
| `M08.REQUIRED_DECISION_MISSING` | Existe la decisión aportada exigida para el tratamiento. | — |
| `M08.DECISION_SCOPE_MISMATCH` | La decisión corresponde a la aplicación y alcance del tratamiento. | — |
| `M08.DECISION_METADATA_INCOMPLETE` | La decisión consigna fecha, aprobador y revisión. | — |
| `M08.PRECONDITION_NOT_ENFORCED` | Una finalidad no aprobada o condición ausente se deniega sin efectos. | `precondition-probe` (registrada) |
| `M08.POSITIVE_CONTROL` | Con la finalidad aprobada y las condiciones cumplidas, la operación permitida procede. | `precondition-probe` (registrada) |
| `M08.GEOLOCATION_EXCEEDS_PURPOSE` | La geolocalización respeta precisión, frecuencia y segundo plano aprobados y ofrece vía alternativa tras el rechazo. *(condicional)* | — |
| `M08.CONSENT_ORDERING` | Un evento antiguo/duplicado no reactiva ni repite efectos; manda la versión mayor. *(condicional)* | `consent-probe` (registrada) |
| `M08.CONSENT_PROPAGATION` | El retiro se propaga y no se informa completo con consumidores desconectados. *(condicional)* | `consent-probe` (registrada) |
| `M08.CONSENT_EVENT_FIELDS` | Los eventos de consentimiento contienen los campos exigidos y edición restringida. *(condicional)* | — |
| `M08.DEFERRED_REVALIDATION` | Las tareas diferidas revalidan la finalidad antes de continuar. *(condicional)* | `consent-probe` (registrada) |
| `M08.NOTICE_METADATA_INCOMPLETE` | El aviso consigna versión, fecha de publicación y responsable. *(condicional)* | — |
| `M08.CATALOG_ENTRY_INCOMPLETE` | Cada tratamiento del catálogo consigna los campos que fija el operador (p. ej. estado, revisión). *(condicional)* | — |
| `M08.BIOMETRIC_NOTICE_INCOMPLETE` | El aviso del tratamiento biométrico informa el sistema, la finalidad específica, el período y cómo ejercer los derechos. *(condicional)* | — |
| `M08.NOTICE_VERSION_MISMATCH` | El aviso es accesible y su versión coincide con el punto de captura. *(condicional)* | — |

## Límites
Un campo `legal_basis` no prueba licitud. Documento presente ≠ autenticidad. Revisión humana siempre pendiente.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
