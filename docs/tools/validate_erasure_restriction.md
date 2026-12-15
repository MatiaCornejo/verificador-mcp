# validate_erasure_restriction (M09)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M09.copy_map`, `M09.retention{days,update_moves_start,trigger,action,exceptions}`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `erasure-cases.json` → `copy_state`, `receipt`, `control_subject`, `positive_control`, `restore`, `deferred_job`, `retention_boundary`, `idempotency`
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M09.RETENTION_RULE_INCOMPLETE` | La regla de retención aporta disparador, duración, acción y excepciones. *(condicional)* | — |
| `M09.EXCEPTION_DECISION_MISSING` | Toda copia en excepción referencia la decisión y la revisión que la sostienen. *(condicional)* | — |
| `M09.ACCESSIBLE_RESIDUAL` | Datos suprimidos/restringidos no son accesibles en ninguna copia. | `erasure-probe` (registrada) |
| `M09.FALSE_COMPLETION` | No se informa completado con destinos pendientes o fallidos. | `erasure-probe` (registrada) |
| `M09.CONTROL_SUBJECT_AFFECTED` | El titular de control y otros titulares no se ven afectados. | `erasure-probe` (registrada) |
| `M09.REACTIVATED_AFTER_RESTORE` | Una restauración no reactiva datos suprimidos. | `erasure-probe` (registrada) |
| `M09.POSITIVE_CONTROL` | Los datos no suprimidos del titular y los de otros titulares siguen accesibles para el uso permitido. | `erasure-probe` (registrada) |
| `M09.ERASURE_NOT_IDEMPOTENT` | Repetir la supresión con la misma clave no duplica efectos ni afecta a otros titulares. *(condicional)* | `erasure-probe` (registrada) |
| `M09.UNACCOUNTED_COPY` | Toda copia del mapa tiene estado observado y no hay copias fuera del mapa. | — |
| `M09.DEFERRED_RESTRICTION` | Una tarea encolada antes del bloqueo se deniega al ejecutarse. *(condicional)* | — |
| `M09.RETENTION_BOUNDARY` | El vencimiento se calcula con la regla aportada y una actualización ordinaria no mueve el inicio. *(condicional)* | — |
| `M09.ERASURE_ORPHAN_RISK` | Al borrar al titular no quedan filas con datos personales sin eliminar por claves foráneas (SET NULL, sin acción o RESTRICT). *(condicional)* | — |

## Límites
No borra personas reales. Un recibo 'éxito' sin observación por destino no prueba supresión.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
