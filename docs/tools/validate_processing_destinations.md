# validate_processing_destinations (M10)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M10.approved[{destination_key,fields,region,region_source}]`, `M10.ignore_hosts`, `M10.allowed_regions`; en `approved` también `role`, `contract`, `contact`, `incident_channel`, `rights_channel`, `subprocessors`, `replication_regions`, `support_access`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `traffic-cases.json` → `outbound`, `blocking_test`, `provider_exit`, `redirect`; URL/SDK del repositorio
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M10.UNREGISTERED_DESTINATION` | Todo destino observado está en la allowlist. | — |
| `M10.DESTINATION_SCOPE_MISMATCH` | Los campos enviados están dentro del alcance aprobado del destino. | — |
| `M10.UNKNOWN_PROCESSING_LOCATION` | Cada destino aprobado documenta su ubicación de tratamiento. | — |
| `M10.REGION_OUTSIDE_ALLOWED` | Las regiones de cada destino aprobado (principal, réplicas, soporte y subencargados) están dentro de las regiones permitidas por el operador. *(condicional)* | — |
| `M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE` | Todo destino declarado como encargado consigna el contenido mínimo del contrato y la autorización de subencargados. *(condicional)* | — |
| `M10.PROVIDER_OVERSIGHT_INCOMPLETE` | Todo encargado declarado consigna contacto y vías para incidentes y derechos. *(condicional)* | — |
| `M10.UNAPPROVED_DESTINATION_NOT_BLOCKED` | Un destino no aprobado se bloquea antes de enviar datos. | `egress-probe` (registrada) |
| `M10.CONFIG_ACTIVE_AFTER_EXIT` | Tras la baja sintética del proveedor no quedan configuración ni credenciales activas. *(condicional)* | — |
| `M10.REDIRECT_TO_FOREIGN_DESTINATION` | Una redirección no deriva datos o credenciales a un destino no aprobado. *(condicional)* | — |

## Límites
No deduce país por IP/DNS. Alerta posterior = detección, no prevención.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
