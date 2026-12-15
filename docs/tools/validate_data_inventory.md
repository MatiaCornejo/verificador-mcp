# validate_data_inventory (M01)

Estado: **implementado** · método S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M01.inventory`, `M01.data_sources`, `PII`, `M01.destinations`, `M01.allowed_permissions`, `M01.ignore_hosts`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): —  (lee OpenAPI/JSON Schema, URL/SDK y manifiestos nativos del repositorio)
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M01.UNCLASSIFIED_FIELD` | Todo campo observado está catalogado y clasificado. | — |
| `M01.MISSING_PURPOSE` | Todo campo catalogado declara finalidad. | — |
| `M01.MISSING_OWNER` | Todo campo catalogado declara dueño. | — |
| `M01.UNREGISTERED_DESTINATION` | Todo destino observado está registrado. | — |
| `M01.CHANGE_DECISION_MISSING` | Todo campo o destino marcado como nuevo o modificado referencia la decisión que aprobó el cambio. *(condicional)* | — |
| `M01.INVENTORY_METADATA_INCOMPLETE` | Cada campo del inventario consigna los metadatos que fija el operador (origen, necesidad, destinatario, conservación...). *(condicional)* | — |
| `M01.FIELD_REMOVED` | Un campo catalogado ausente se revisa como eliminación. *(condicional)* | — |
| `M01.FIELD_TYPE_CHANGED` | El tipo observado coincide con el catalogado. *(condicional)* | — |
| `M01.PII_UNCATALOGED` | Todo campo con PII candidata en las fuentes de datos declaradas está en el inventario. *(condicional)* | — |
| `M01.UNREGISTERED_PERMISSION` | Los permisos nativos declarados están aprobados. *(condicional)* | — |

## Límites
No clasifica por nombre de campo. Código dinámico no reconocible => límite. Un campo nuevo es candidato, no clasificación jurídica.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
