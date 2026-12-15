# validate_password_storage (M04)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M04.baseline` (por algoritmo), `M04.synthetic_passwords`, `M04.delegated_idp`, `M04.exports[{export_id,path,fields?}]`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `credentials.json` (sintéticas), exportaciones declaradas en `M04.exports` (CSV/JSON/JSONL/SQL); código del repositorio
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M04.PLAINTEXT_PASSWORD` | No se almacenan contraseñas en claro. | — |
| `M04.REVERSIBLE_PASSWORD` | No se usa cifrado reversible para contraseñas. | — |
| `M04.FAST_HASH` | No se usa hash rápido genérico para contraseñas. | — |
| `M04.PARAMETERS_BELOW_BASELINE` | Parámetros de la KDF cumplen la baseline aportada. | — |
| `M04.UNKNOWN_CREDENTIAL_FORMAT` | Todo formato almacenado es reconocido. | — |
| `M04.SALT_REUSE` | Misma contraseña sintética produce sal/hash distintos. *(condicional)* | — |

## Límites
Solo cubre rutas y formatos examinados. Sin baseline => `inconclusive`. IdP delegado => se declara qué falta.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
