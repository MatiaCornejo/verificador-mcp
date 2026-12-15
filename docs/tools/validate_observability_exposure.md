# validate_observability_exposure (M02)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M02.sinks[{sink_id,path,allowed,window}]`, `M02.canaries` (`SYNTH_<run>_<caso>`)
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): exportaciones de sinks; `observability-cases.json` → `audit_tamper`
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M02.CANARY_LEAK` | Ningún canario sintético aparece en un sink prohibido. | `seed-canary-routes` (registrada) |
| `M02.AMBIGUOUS_PATTERN` | Los sinks prohibidos no contienen patrones de PII/secreto. | — |
| `M02.PII_IN_LOG` | Los sinks prohibidos no contienen PII según los patrones del operador. *(condicional)* | — |
| `M02.AUDIT_TAMPERING` | Una cuenta sin permiso no puede modificar registros de prueba. *(condicional)* | `audit-probe` (registrada) |
| `M02.PERSONAL_DATA_IN_LOG_CALL` | Las llamadas de logging del código no registran datos personales, secretos ni registros completos. *(condicional)* | — |
| `M02.SINK_UNAVAILABLE` | Todo sink configurado respondió con su exportación. | — |

## Límites
Cero coincidencias con fuentes ausentes no es aprobado. Patrón ambiguo => `review_required`. La medición activa requiere una sonda autorizada. La demo solo inspecciona la muestra.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
