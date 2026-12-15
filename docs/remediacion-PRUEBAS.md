> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Remediación · Validación de la segunda entrega

Windows · Python 3.13 · pytest 9.1.1 · MCP 2.3.0 · OpenSSL 3.1.1

| Versión | Total | Aprobadas | Fallidas |
|---|---:|---:|---:|
| Original | 934 | 895 | 39 |
| Primera entrega Remediación | 956 | 945 | 11 |
| Segunda entrega Remediación | 1102 | 1101 | 1 |

La última ejecución se realizó en una sola invocación de pytest con JUnit. Se cruzaron los identificadores con las dos ejecuciones de la entrega anterior. No hubo omisiones ni errores de colección. Los casos de estructura editorial no acreditan eficacia de los controles.

## Resultado por conjunto

| Carpeta | Total | Aprobadas | Fallidas |
|---|---:|---:|---:|
| integration | 78 | 78 | 0 |
| unit | 375 | 374 | 1 |
| validation | 481 | 481 | 0 |
| remediation | 168 | 168 | 0 |

## Pendiente por permisos

- tests.unit.test_core.test_symlink_escape_rejected

El sistema denegó crear un enlace simbólico real (WinError 1314). El ensayo sigue fallando de forma visible. La prueba adicional con resolución de ruta simulada verifica el rechazo de una ruta fuera del ámbito, pero no sustituye la prueba del sistema de archivos.

## Pruebas recuperadas en Windows

Se usan procesos de prueba compilados localmente desde tests/fixture.cs en vez de scripts de shell en Windows. Los datos de ejemplo son sintéticos o capturas almacenadas. No se ejecutaron los escáneres reales ni una restauración productiva. No se repitió la suite en Linux o Docker.

- tests.unit.test_build_probes.test_probe_runs_fixed_argv_without_network_or_auto_update
- tests.unit.test_build_probes.test_probe_failure_modes_never_produce_an_observation
- tests.unit.test_build_probes.test_m12_executes_probes_and_evaluates_their_output_as_own_evidence
- tests.unit.test_build_probes.test_m12_probe_artifact_digest_and_stale_advisories
- tests.unit.test_build_probes.test_m12_stores_sbom_and_grype_output_as_redacted_evidence
- tests.unit.test_build_probes.test_m12_finding_summary_groups_by_unique_cve_and_library
- tests.unit.test_build_probes.test_m12_writes_unique_vulnerability_table_with_cves_and_libraries
- tests.validation.test_validacion.test_scenario[M06-M06-V31]
- tests.validation.test_validacion.test_scenario[M06-M06-V32]
- tests.validation.test_validacion.test_scenario[M06-M06-V33]

## Flujo de remediación

El cliente stdio enumeró 27 herramientas en el perfil REM. La demostración de A y B validó cinco salidas frente a sus esquemas. Los 136 casos de estructura comprueban la existencia de pasos, pruebas propuestas y criterios. Solo el piloto M04.FAST_HASH cuenta con tres oráculos directos propios en tests/remediation/test_guide.py.

[Ejemplo de salida](remediacion-DEMO.json) · [Instrucciones](remediacion-ESTADO.md)

## Reproducir

Con el entorno instalado, ejecutar desde la raíz de la copia:


## Comprobaciones de flujo añadidas

- tests.remediation.test_workflow.test_stdio_flow · pass
- tests.remediation.test_workflow.test_pagination_and_access · pass
- tests.remediation.test_workflow.test_comparison_guards[duplicate-AMBIGUOUS_MATCH] · pass
- tests.remediation.test_workflow.test_comparison_guards[missing-COVERAGE_LOSS] · pass
- tests.remediation.test_workflow.test_comparison_guards[policy-CRITERIA_CHANGED] · pass
- tests.remediation.test_workflow.test_comparison_guards[unbound-UNVERIFIED_REVISION] · pass
- tests.remediation.test_workflow.test_reordering_and_regression · pass
- tests.remediation.test_workflow.test_confirmed_language[demo.py-stored = hashlib.sha256(password.encode()).digest()-python] · pass
- tests.remediation.test_workflow.test_confirmed_language[Demo.java-String password; MessageDigest.getInstance("MD5");-java] · pass
- tests.remediation.test_workflow.test_resolved_path_outside_scope · pass
