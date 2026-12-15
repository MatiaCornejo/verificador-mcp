# list_validation_capabilities

Estado: **implementado**.

## Llamada
`target_id`.

## Resultado
Por check: reglas, `inspect`/`isolated_test` y sonda requerida. Por punto de ficha (112): reglas, `missing_probes`. Por superficie (40): `static_manifest_inspection_only`, `provided_evidence_only_no_device_connector` o `static_and_provided_evidence`. Consulta implemented_probes y los permisos del perfil por separado.

## Límites
No ejecuta nada. Distingue sonda ausente (falta de acceso) de regla no implementada.
