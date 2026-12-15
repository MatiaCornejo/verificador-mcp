# validate_test_data (M03)

Estado: **implementado** · método S+M

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M03.datasets[{dataset_id,path}]`, `M03.required_safeguards`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `provenance.json` + datasets
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M03.MANIFEST_HASH_MISMATCH` | El hash del dataset coincide con el manifiesto de procedencia. | — |
| `M03.PROVENANCE_UNKNOWN` | Todo dataset declara procedencia. | — |
| `M03.PRODUCTION_COPY_UNAUTHORIZED` | Una copia productiva tiene autorización y salvaguardas requeridas. | — |
| `M03.IDENTIFIERS_IN_SYNTHETIC` | Un dataset sintético no contiene identificadores reales según reglas declaradas. | — |
| `M03.PSEUDONYM_AS_ANONYMOUS` | Seudonimización no se presenta como anonimización. | — |

## Límites
Que no se hallen patrones no prueba que sea sintético. Un hash no es anonimización.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
