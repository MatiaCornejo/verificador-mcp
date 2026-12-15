# validate_data_subject_rights (M07)

Estado: **implementado** · método S+M

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M07.sources`, `M07.temporal_cases`, `M07.export_fields`, `M07.deadline_rule{unit,amount,holidays}`, `M07.authorized_actor_roles`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `rights-cases.json` → `receipt`, `identity_review`, `opposition`, `blocking`, `delivery`, `deadline`, `right_execution`, `rectification`, `portability`, `idempotency`, `request_history`
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M07.ORIGINAL_RECEIPT_CHANGED` | El ingreso original no cambia al derivar/reasignar. | `rights-probe` (registrada) |
| `M07.THIRD_PARTY_DATA_EXPOSED` | La respuesta no incluye datos de terceros. | `rights-probe` (registrada) |
| `M07.UNSAFE_DELIVERY` | La entrega es autenticada y los enlaces vencidos se rechazan. | `rights-probe` (registrada) |
| `M07.IDENTITY_REVIEW_MISSING` | Antes de ejecutar el derecho se revisó la identidad y, si se actúa por representación, la representación. *(condicional)* | `rights-probe` (registrada) |
| `M07.REQUEST_HISTORY_INCOMPLETE` | El historial de la solicitud conserva decisiones y comunicaciones, cada evento con tipo, instante y actor. *(condicional)* | — |
| `M07.DEADLINE_CAUSE_ACTOR_MISSING` | Toda suspensión, ampliación o rechazo del plazo consigna causal y un actor autorizado según el operador. *(condicional)* | — |
| `M07.DEADLINE_CRITERION_FAILED` | El cómputo de plazos coincide con los casos de referencia aprobados. | `rights-probe` (registrada) |
| `M07.INCOMPLETE_RIGHT_EXECUTION` | El derecho se ejecutó en todas las fuentes del alcance. | `rights-probe` (registrada) |
| `M07.RECTIFICATION_OVERWRITTEN` | Un evento antiguo no sobrescribe el valor corregido y un destino caído queda pendiente. *(condicional)* | — |
| `M07.PORTABILITY_INCOMPLETE` | La exportación es completa respecto del alcance, parseable y autorizada. *(condicional)* | — |
| `M07.RIGHT_NOT_IDEMPOTENT` | Repetir la solicitud con la misma clave no duplica efectos. *(condicional)* | `rights-probe` (registrada) |
| `M07.RIGHT_CAPABILITY_NOT_FOUND` | Cada derecho declarado por el operador tiene una ruta que lo atiende en el código examinado. *(condicional)* | — |

## Límites
No inventa plazos: sin regla aprobada el criterio queda pendiente. Respuesta enviada ≠ ejecución completa.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
