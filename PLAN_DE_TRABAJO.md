# Plan de trabajo de MCP 1.0

Estado al 15 de diciembre de 2026. Las cifras, evidencias y decisiones están en [la campaña Linux](docs/validacion/CAMPANA_LINUX.md) y en [las decisiones](docs/decisiones/README.md). El paquete de traslado no es una aprobación de publicación.

| Prioridad | Trabajo | Estado |
|---|---|---|
| P0 | Verificar transferencia y construcción | Hecho. Huellas correctas, imágenes construidas, versión 1.0 y usuario sin privilegios |
| P0 | Ejecutar colección, contratos y suite | Hecho. 1.405 casos, 0 fallidos, 1 omitido (junction de Windows) |
| P0 | Validar STDIO, agregado y persistencia | Hecho. Laboratorio 12/12, 300 UUID íntegros, sin aprobaciones indebidas |
| P0 | Validar interfaz de usuario | Hecho. 28 herramientas, informe de M02, sugerencia y remediación |
| P1 | Reconciliar documentación y normas | Hecho, salvo la revisión humana de los mapeos (Y05) con [la hoja de revisión](docs/validacion/REVISION_MAPEOS.md). Vínculo C12–M03 aprobado |
| P1 | Revisar falsos favorables, positivos y omisiones | Hecho. Once pases vacuos corregidos; 0/0/0 frente a los escenarios |
| P1 | Revalidar las propuestas de corrección | Hecho. Muestra anterior y corregida de M02; `verify_remediation` sin cierre automático |
| P2 | Ampliar pruebas por regla | Hecho. 136/136 reglas con par |
| P2 | Integrar resultados en la memoria | En revisión: borrador `docs/capitulo_validacion_linux_borrador.tex` |

## Pendiente para publicar la v1.0
1. Revisión humana de los mapeos y paso de las filas aprobadas a `project_mapping`.
2. Revisión del capítulo de validación.
3. Autorización expresa de `bash packaging/release.sh --confirm 1.0`.

## Iteraciones siguientes
- **1.1:**
  - kinds `rectification`, `portability`, `geolocation`, `deferred_job` y `redirect` en las sondas
  - sonda de autenticación para M04-V30
  - predicado de elegibilidad de C25
  - reglas de C20
  - `scanners_dir` en el framework de escenarios
  - homogeneizar `UNREGISTERED_DESTINATION` entre M01 y M10 y la ausencia en `M07.REQUEST_HISTORY_INCOMPLETE`
  - `not_executed` para reglas condicionales sin material
- **1.2:**
  - reglas para los subcriterios GAP y `not_covered`
  - cruce de M08 con el inventario de M01
  - detectores configurables
  - vínculo de `assessments.json` con la revisión
- **2.0:**
  - conectores para móvil y escritorio
  - transporte MCP remoto autenticado
  - imagen arm64
  - releases firmadas con SBOM
  - `provided_review_verified`
  - adaptadores de solo lectura para bases de ensayo

## Registro por incidente

Usar módulo, regla, escenario, revisión, entrada, resultado esperado, resultado observado, evidencia, origen, severidad, causa probable, prueba de regresión, decisión y responsable. No guardar datos de usuarios reales. Separar falta de evidencia de fallo demostrado.

## Métricas de cierre

- **Regla probada según el manifiesto:** tiene un caso favorable y otro adverso o de revisión, con identificadores explícitos. Las reglas de cobertura declaradas aceptan `inconclusive` como resultado adverso.
- **Falso favorable:** defecto conocido que recibe un resultado favorable. Se informa con el denominador de casos adversos.
- **Falso positivo:** muestra válida marcada como fallida. Se informa por módulo.
- **Omisión:** defecto esperado sin un caso localizable de su regla.
- **Repetibilidad:** igualdad por regla, estado, origen y bloqueos entre las tres repeticiones.
- **Persistencia:** cada UUID y sus huellas se comprueban después de retirar los contenedores.

Solicitar una decisión separada antes de generar la distribución de usuario. Mantener el proyecto de desarrollo sin eliminar carpetas.
