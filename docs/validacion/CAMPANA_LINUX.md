# Campaña Linux · Verificador MCP 1.0

15 de diciembre de 2026. Primera ejecución funcional del árbol de mantenimiento en Linux con Docker. Resultados medidos en esta campaña; las cifras históricas de Windows se citan solo para contraste y siguen en [la línea base](LINEA_BASE.md).

## Entorno

| Elemento | Valor |
|---|---|
| Arquitectura | linux/amd64, kernel 6.8.0 |
| Docker / Compose | 27.2.0 / v2.26.1, contexto `default`, usuario sin privilegios (UID 1000) |
| Imagen base | `python:3.12-slim@sha256:5b5fe805…6ec15016` |
| Imagen de desarrollo | `verificador-mcp-dev:1.0` `sha256:ea8095de…27818` |
| Imagen runtime (laboratorio) | `verificador-mcp:1.0` `sha256:12eeb147…61044` |
| Integridad de entrada | `PROYECTO.sha256` y `docs/fuentes/origen.sha256` correctos antes de editar |

Incidencia de entorno: la red bridge del motor no tenía salida al iniciar (DNS y TCP bloqueados). Las primeras imágenes se construyeron con `docker build --network host` y el mismo Dockerfile y argumentos. Tras reiniciar el motor la red bridge quedó operativa y el resto de la campaña usó los scripts oficiales.

## Resultados ejecutados

| Paso | Resultado | Evidencia (`artifacts/`) |
|---|---|---|
| collect | 1.266 casos, sin errores de colección | `dev-HUZNxEKm` |
| contracts | 11 aprobadas | `dev-ZThLTGf5` |
| distribution-check | 9 aprobadas | `dev-CYUkgTtZ` |
| test (inicial) | 1.253 aprobadas, 12 fallidas, 1 omitida | `dev-v9VJhdVG` |
| test (tras correcciones) | **1.265 aprobadas, 0 fallidas, 1 omitida** (junction de Windows) | `dev-97RA9GoB` |
| docs-check | Diferencia en plantillas de proyecto, incorporada; segunda pasada consistente | `dev-CgLBubb8`, `dev-0aIIW0gd` |
| validation | 12 expedientes, 457 escenarios; tabla resumen idéntica al histórico | `dev-CZqBLtya` |
| lab.sh | 4 escenarios × 3 repeticiones aprobados; 300 UUID distintos persistentes e íntegros; STDIO con 23 herramientas | `lab-e6a04021-3fcc-4611-9fc9-7a19a456845d` |
| Demo de usuario (perfil con remediación) | STDIO 28 herramientas; agregado `blocked`, 12 módulos, `legal_conclusion=not_determined`, `truncated=false`; M02 `fail` con `M02.CANARY_LEAK`; 5 herramientas de remediación sin error; `verify_remediation` informa `persists` y `automatic_closure=false`; 15 informes íntegros | `demo-val-20261215000919` |

La demo se ejecutó con un proyecto Compose propio (`demo-val`) y el contenedor `verificador-mcp-val`, porque en el equipo existe otro contenedor con el nombre reservado.

## Correcciones aplicadas

| Fallo | Causa | Cambio |
|---|---|---|
| 8 pruebas de `tests/unit/test_build_probes.py` y escenarios M06-V31/V32/V33 | El tmpfs `/tmp` del contenedor de mantenimiento se montaba `noexec` (comportamiento por defecto de Docker). Las sondas sintéticas de syft/grype y el procedimiento de restauración generados en `tmp_path` no podían ejecutarse y los módulos quedaban `inconclusive`. En Windows no aparecía | `compose.dev.yml`: `tmpfs: ["/tmp:mode=1777,exec"]`. Solo el contenedor de pruebas. Se conservan `read_only`, `network none`, `cap_drop ALL`, `no-new-privileges`, `nosuid` y `nodev`. Laboratorio y servicio de usuario sin cambios |
| `test_standards.py::test_tampered_local_catalog_is_declared_and_not_used` | La prueba apuntaba `VERIFICADOR_CATALOG` a `catalogs/catalogs/…`, de modo que no encontraba `standards/`. Error de la prueba, independiente de la plataforma | Ruta corregida en la línea 54. Aserciones sin cambios |
| docs-check | El código declara `M05.deny_codes` (lo lee `checks/m05_authorization.py:36`) y las plantillas no lo incluían | Regenerados `templates/project.template.json` y `templates/project.campos.json` |

No se modificó código de producto, expectativas de escenarios, fuentes normativas ni la versión 1.0.

## Cobertura de las 136 reglas

Contraste regla a regla del manifiesto Linux (`dev-97RA9GoB/build-manifest.json`) con `reglas-historicas.csv`: **las 136 reglas tienen el mismo estado de par**. Ninguna regla carece de aserciones ejecutadas.

| Módulo | Reglas | Con par | Sin par | Falta favorable | Falta adverso | Otro |
|---|---:|---:|---:|---:|---:|---:|
| M01 | 10 | 5 | 5 | 5 | 0 | 0 |
| M02 | 6 | 3 | 3 | 2 | 1 | 0 |
| M03 | 5 | 2 | 3 | 3 | 0 | 0 |
| M04 | 6 | 3 | 3 | 3 | 0 | 0 |
| M05 | 19 | 9 | 10 | 9 | 1 | 0 |
| M06 | 7 | 4 | 3 | 3 | 0 | 0 |
| M07 | 12 | 5 | 7 | 7 | 0 | 0 |
| M08 | 15 | 4 | 11 | 11 | 0 | 0 |
| M09 | 12 | 6 | 6 | 6 | 0 | 0 |
| M10 | 9 | 4 | 5 | 5 | 0 | 0 |
| M11 | 10 | 4 | 6 | 6 | 0 | 0 |
| M12 | 25 | 10 | 15 | 14 | 0 | 1 |
| **Total** | **136** | **59** | **77** | **74** | **2** | **1** |

- Falta adverso: `M02.SINK_UNAVAILABLE` y `M05.MATRIX_NOT_COVERED` (solo `passed` e `inconclusive`).
- Otro: `M12.BUILD_TOOL_METADATA_MISSING` solo tiene `inconclusive`.
- 20 de las 74 sin favorable dependen de una sonda: rights-probe 5, erasure-probe 5, authz-probe 3, consent-probe 3, crypto-probe 2, egress-probe 1, precondition-probe 1 (más sbom-syft en la regla de M12).
- Puntos de ficha con todas sus reglas probadas: 27 de 112 (igual que el histórico). Controles: 27. Superficies: 40.
- Brechas de validación frente al SPEC: una mayor, M04-V30 (la autenticación real en `isolated_test` no se ejecuta). Sin pases indebidos.
- `complete_delivery=false`: faltan pares, hay sondas que requieren objetivo de ensayo, mobile/desktop sin conector y aceptación incompleta.

Contraste con la línea base: Windows registró 1.246 casos (1.245 aprobados y 1 omitido). Linux registra 1.266 casos (1.265 aprobados y 1 omitido); los 20 casos adicionales corresponden a las pruebas de contratos, fuentes, distribución y laboratorio añadidas en la integración. La prueba de enlace simbólico omitida en Windows se ejecutó y aprobó en Linux; la omitida en Linux es la de junction de Windows.

## Verificación final y mecanismo de release

Se añadió `packaging/release.sh` (licencia Apache-2.0, solo linux/amd64, remediación habilitada en el perfil de ejemplo). Ensayo `bash packaging/release.sh --dry-run` sobre el árbol final, sin generar ZIP (`artifacts/release-29088b1a-13b4-40fc-aa1a-eb83a5cc9320`):

| Requisito | Resultado | Evidencia |
|---|---|---|
| Suite completa | 1.290 casos: 1.289 aprobados, 0 fallidos, 0 errores, 1 omitido (incluye 24 pruebas nuevas del generador) | `dev-GQs9efib` |
| docs-check | Consistente | `dev-hAQyw55C` |
| Laboratorio con imagen de distribución (UID 10001) | 12 ejecuciones aprobadas, 300 informes íntegros | `lab-af9b0b57-ee90-4808-b8b3-124707782495` |
| Imagen validada y exportada | `sha256:38fcc6ad…077fa`, mismo ID en laboratorio y exportación | `gates.json` |
| Candidato | `verify.py` aceptado antes y después del sellado | `release-manifest.json` |
| Prueba de humo del paquete | M02 `fail` con `M02.CANARY_LEAK`; STDIO con 28 herramientas | `smoke-*.log` |

`dist/` permanece vacío. La generación exige `--confirm 1.0` y una autorización expresa.

## Ampliación de pares por regla (P1 y P2)

Se añadieron 72 escenarios sintéticos en `tests/validation/scenarios_m*.py`, sin modificar escenarios existentes ni código de producto. Campaña completa en Docker (`artifacts/dev-SdisM9Vr`): **1.362 casos, 0 fallidos, 0 errores, 1 omitido**. Expedientes regenerados en `artifacts/dev-twuSkiUe` e incorporados a esta carpeta.

| Métrica | Antes | Después |
|---|---:|---:|
| Reglas con par (favorable + adverso) | 59/136 | **111/136** |
| Puntos de ficha con todas sus reglas probadas | 27/112 | **69/112** |
| Escenarios de validación | 457 | 529 |
| Brechas mayores documentadas | 1 | 4 |
| Pases indebidos documentados | 0 | 3 |

Por módulo (reglas con par / total): M01 8/10, M02 5/6, M03 5/5, M04 6/6, M05 15/19, M06 7/7, M07 7/12, M08 11/15, M09 7/12, M10 8/9, M11 8/10, M12 24/25.

Las 25 reglas sin par se dividen así:
- **20 dependen de sondas activas** (P3): authz 3, rights 5, precondition 1, consent 3, erasure 5, egress 1, crypto 2.
- **5 no pueden emitir uno de los dos estados con el código actual**: `M01.FIELD_REMOVED`, `M01.FIELD_TYPE_CHANGED`, `M02.SINK_UNAVAILABLE`, `M05.MATRIX_NOT_COVERED` y `M12.BUILD_TOOL_METADATA_MISSING`. Requieren decisión de diseño.

Las tres brechas nuevas son pases vacuos, en los que la regla aprueba sin la observación necesaria. Quedan fijadas como escenarios con `conforms=False`: M05-V58 (`BIOMETRIC_CONTROL_FAILED`), M10-V38 (`CONFIG_ACTIVE_AFTER_EXIT`) y M11-V47 (`REVOKED_CREDENTIAL_VALID`). La revisión de código detectó el mismo patrón en `M08.NOTICE_VERSION_MISMATCH`, `M08.CONSENT_EVENT_FIELDS`, `M05.SPECIAL_PROFILE_INHERITED`, `M06.EXCESSIVE_BACKUP_ACCESS` y `M07.DEADLINE_CAUSE_ACTOR_MISSING`, todavía sin escenario de brecha. Su corrección (devolver `inconclusive` sin observación) modifica código de producto y está pendiente de aprobación.

## Cierre técnico de la v1.0 (fases 1 a 4)

Aplicado con las decisiones del 15 de diciembre de 2026 registradas en [decisiones](../decisiones/README.md). Esto sustituye el estado intermedio de la sección anterior.

**Correcciones de producto:**
- **Pases vacuos:** once pasan a `inconclusive` cuando falta la observación. Son el sink JSONL de M02, `BIOMETRIC_CONTROL_FAILED` y `SPECIAL_PROFILE_INHERITED` de M05, `EXCESSIVE_BACKUP_ACCESS` de M06, `NOTICE_VERSION_MISMATCH` y `CONSENT_EVENT_FIELDS` de M08, `DEFERRED_RESTRICTION` y `FALSE_COMPLETION` de M09, `CONFIG_ACTIVE_AFTER_EXIT` de M10, `REVOKED_CREDENTIAL_VALID` de M11 y la lista de aplicabilidad vacía de M12.
- **Actor sin roles de referencia en M07:** pasa a `review_required`.
- **Estados nuevos:**
  - `M01.FIELD_REMOVED` y `M01.FIELD_TYPE_CHANGED` emiten `passed`.
  - `M05.MATRIX_NOT_COVERED` y `M12.BUILD_TOOL_METADATA_MISSING` emiten `review_required`.
  - `M02.SINK_UNAVAILABLE` queda declarada como regla de cobertura en el manifiesto.
- **Reglas sin sonda que las produzca:** cinco reglas cuya sonda no produce su `kind` se declaran como evidencia aportada. El manifiesto completa además los campos del §38.2.
- **Versiones de detector:** M01, M07, M10 y M11 pasan a 1.1.0; M02, M05, M06, M08, M09 y M12, a 1.2.0.
- **Ejemplos y laboratorio:** se completó el caso biométrico.

**Verificación integrada:**

| Comprobación | Resultado | Evidencia (`artifacts/`) |
|---|---|---|
| Suite completa | 1.405 casos: 1.404 aprobados, 0 fallidos, 0 errores, 1 omitido | `dev-vn218HkX` |
| Reglas con par | **136/136** (una regla de cobertura declarada) | manifiesto de `dev-vn218HkX` |
| Puntos con todas sus reglas probadas | **112/112** | ídem |
| Validación | 566 escenarios (150 ausente, 104 correcto, 231 defectuoso, 81 límite); 565 conformes; única brecha M04-V30, límite aceptado; 0 pases indebidos | `dev-m0Cf5R9B` |
| docs-check | 4 fichas de herramientas regeneradas por las sondas retiradas; segunda pasada consistente | `dev-fkuzglKv`, `entorno-20261214/int-docs2.out` |
| Ensayo de release | Suite, docs-check y laboratorio (12/12, 300 informes íntegros); imagen `sha256:6970eace…cfa0`; prueba de humo con M02 `fail` y 28 herramientas por STDIO; sin ZIP | `release-*` de `entorno-20261214/release-dry-run-2.out` |
| Remediación completa | M02 antes: `fail` con `CANARY_LEAK`. Corrección autorizada en copia (identificador opaco, nueva exportación, revisión `qa-2`) y después: `pass`. `verify_remediation`: `CANARY_LEAK` en `improvement_observed`, `automatic_closure=false`, revisión humana pendiente | `remediacion-*` |

**Métricas de cierre**, medidas contra escenarios sintéticos del SPEC y no como tasas en aplicaciones reales:
- Falsos favorables: 0 sobre 231 escenarios adversos y 150 de evidencia ausente.
- Falsos positivos: 0 sobre 104 escenarios favorables.
- Omisiones: 0 sobre 231 escenarios adversos.
- Repetibilidad: 3 repeticiones idénticas por escenario de laboratorio.
- Persistencia: 300 UUID verificados tras retirar el contenedor.

## Siguiente decisión

1. Revisión humana de los mapeos en [la hoja de revisión](REVISION_MAPEOS.md) (Y05).
2. Revisión del borrador del capítulo de validación de la memoria.
3. Autorización expresa para `bash packaging/release.sh --confirm 1.0`.

Los directorios de artefactos contienen rutas locales. Comparte solo extractos revisados.
