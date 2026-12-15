# get_evidence_template

Estado: **implementado** · solo lectura · no escribe archivos ni ejecuta pruebas.

## Llamada
`target_id`, `check` (M02 y M05–M12), `scope_id`, `reference_set_id?`, `kinds?`. `scope_id` y `reference_set_id` deben cumplir el formato de ID; `check` debe estar en `allowed_checks` del perfil.

## Resultado
Por archivo de evidencia del check: la envoltura `evidence-cases/1` con un caso por `kind` (campos que el check lee, en `null`), una guía (`how`) y las reglas que alimenta. Cada caso lleva `template: true`: el verificador lo descarta mientras no se complete, así que una plantilla vacía nunca produce `pass`. Con `reference_set_id` genera un caso por combinación de `M05.matrix` y uno `mfa_config` por rol de `M05.privileged_roles`.

## Límites
Solo cubre los `kind` que el check lee (un test lo contrasta con el código). El operador ejecuta la prueba, escribe lo observado y quita `template`; el reporte queda como evidencia aportada. Formato: [../EVIDENCIA.md](../EVIDENCIA.md).
