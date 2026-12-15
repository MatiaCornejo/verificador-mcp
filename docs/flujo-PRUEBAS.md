> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Flujo de trabajo · Pruebas del 13 de diciembre de 2026

Windows, Python 3.13, pytest 9.1.1, OpenSSL de Git para Windows y un entorno local con las dependencias de Contexto. El servidor y los clientes stdio se ejecutaron con el código fuente de Flujo de trabajo. Consolidación de resultados JUnit por grupo, usando la última ejecución de cada uno.

| Grupo | Ejecutadas | Aprobadas | Fallidas | Omitidas |
|---|---:|---:|---:|---:|
| Integración | 78 | 78 | 0 | 0 |
| Remediación | 204 | 204 | 0 | 0 |
| Unitarias | 406 | 405 | 1 | 0 |
| Validación | 481 | 481 | 0 | 0 |
| Total | 1169 | 1168 | 1 | 0 |

Las 31 pruebas añadidas en tests/unit/test_integridad.py pasaron. Cubren denegaciones, controles positivos, restricciones HTTP y TLS, vínculo de superficie, huellas externas, datos sensibles en informes y artefactos, campos en eventos y formularios, migración y comparación de sales. Los escenarios conocidos se actualizaron para exigir los resultados corregidos. Se conservaron muestras negativas sin vincular para M03, M04 y M08.

## Incidencias reproducibles y límites

- test_symlink_escape_rejected falla antes de ejecutar el verificador. Windows deniega crear el enlace simbólico de la muestra con WinError 1314. La creación alternativa de una unión de directorios también recibió acceso denegado. No se omitió la prueba original.
- En una ejecución simultánea con otros grupos, M07-V35 completó 6 de 7 casos de la sonda local y produjo inconclusive. Se repitió el grupo completo de validación de forma aislada y pasaron los 481 casos. No se determinó la causa del fallo intermitente.
- El [consolidado de escenarios](validacion/CONSOLIDADO.md) registra una brecha explícita de autenticación real en M04-V30. Ninguno de los 457 escenarios registra un pass indebido según los criterios evaluados. Esto no garantiza el comportamiento fuera de la muestra.
- No se validaron Linux, Docker, aplicaciones productivas ni la cobertura completa de los 43 subcriterios parciales históricos. Tampoco se acredita cumplimiento legal.

## Reproducción desde la raíz con dependencias de prueba instaladas

~~~powershell
$env:PYTHONPATH = (Resolve-Path src).Path
$env:PYTHONUTF8 = "1"
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = "1"

~~~

Los ensayos locales usan puertos de bucle local, OpenSSL y dobles de herramientas de construcción. Las pruebas que requieren enlaces simbólicos necesitan un entorno que permita crearlos. Los grupos se pueden ejecutar en secuencia. El script scripts/gen_validacion.py vuelve a ejecutar los escenarios para generar la documentación.
