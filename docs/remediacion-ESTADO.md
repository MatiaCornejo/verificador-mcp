> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

> Documento histórico de Remediación. Para esta copia consultar [Contexto](contexto.md).

# Remediación · Segunda entrega experimental

**Estado del 12 de diciembre de 2026.** La copia mantiene la interfaz base 2.2 con 22 herramientas. Con `remediation_enabled = true` publica 27. El ZIP original no se ha modificado. Las herramientas de remediación leen expedientes y no aplican cambios ni ejecutan las pruebas que sugieren.

[Diseño inicial](remediacion.md) · [Pruebas](remediacion-PRUEBAS.md) · [Respuesta real de la demostración](remediacion-DEMO.json)

## Ejecución rápida

Desde la raíz de esta copia en Windows y PowerShell, con Python 3.13 y un entorno virtual nuevo:

```powershell

```



## Flujo reproducible

1. Ejecutar validate_password_storage dos veces con target_id=credenciales-demo, scope_id=demo y reference_set_id=demo. Para A usar evidence_set_id=demo. Para B usar evidence_set_id=after. Se mantiene la misma revisión y cambia la evidencia aportada. Guardar los dos report_id.
2. Llamar generate_remediation_plan con el mismo target_id y scope_id y report_ids=[A]. Elegir la tarea M04.FAST_HASH y guardar su item_id. En el ejemplo, A falla por formato de credencial sintética.
3. Llamar get_remediation con report_id=A e item_id. También admite una consulta por rule_id en lugar del item_id. La guía de M04.FAST_HASH contiene precondiciones, pasos, reversión, evidencias y referencias de prueba.
4. Con el mismo item_id ejecutar suggest_code_changes y generate_remediation_tests. En este ejemplo no se ha observado código, por lo que se obtiene una orientación general. La opción format=pytest_outline añade una plantilla para conectar a fixtures de prueba propios.
5. Llamar verify_remediation con before_report_id=A y after_report_id=B. El resultado de B es pass en la muestra. La comparación muestra una mejora de formato y conserva como indeterminados los demás casos sin identidad inequívoca. No demuestra implementación, autenticación, migración ni cumplimiento jurídico.

## Alcance real por herramienta

| Operación | Qué entrega | Límites |
|---|---|---|
| get_remediation | Selección por regla u ocurrencia. Distingue defecto, candidato, falta de evidencia, capacidad y contexto. | Hasta 100 coincidencias. Una guía manual piloto y 135 borradores derivados del criterio, acción, entradas y recomendaciones por módulo. No hay aprobación editorial general. |
| generate_remediation_plan | Tareas por ocurrencia con rol, acción, prioridad orientativa, informe, grupo de revisión, triage y dependencias. | 1–32 informes M únicos. page_size entre 1 y 100. Reutilizar next_cursor con los mismos argumentos. No fusiona causas inferidas. La dependencia implementada exige reconciliar primero una discrepancia de hash de M03 dentro del mismo informe. |
| suggest_code_changes | Pasos de modificación, aceptación y reversión. | Las variantes python y java de M04.FAST_HASH se basan en el tipo de archivo observado por el lector estático. No identifica el framework ni escribe un parche. Los demás casos reciben orientación general o una indicación de que faltan pruebas. |
| generate_remediation_tests | Diseños positivo, negativo e insuficiente para el criterio. | La plantilla pytest requiere run_synthetic_case y expected_case. Los oráculos del piloto son ejecutables en tests/remediation/test_guide.py. Los demás diseños no equivalen a pruebas de comportamiento ejecutadas. |
| verify_remediation | Compara expedientes del mismo objetivo, alcance y módulo. Mantiene las regresiones visibles aunque se seleccione un subconjunto. | Correlación semántica limitada a M04.FAST_HASH sobre credentials.json con scenario_id. No cierra hallazgos automáticamente. Hasta 2.500 casos combinados. |

**Prioridades.** P0 indica que el expediente no permite una conclusión atribuible. P1 identifica fallos observados con revisión acreditada. P2 agrupa tareas de evidencia o revisión. No asignar gravedad jurídica a esta clasificación. Las reglas opcionales no ejecutadas se contabilizan y se incluyen en el detalle al usar include_optional=true.

**Interpretación de la comparación.** Usar un scenario_id sintético estable de 1–64 caracteres alfanuméricos, punto, guion o guion bajo. No usar nombres o identificadores de personas. La clave incorpora objetivo, alcance, módulo, regla, superficie y tipo de origen. El orden de filas puede cambiar. La referencia efectiva, excluidos la revisión y digest del artefacto, el método de ejecución, entorno y versión del módulo deben ser comparables. El operador declara el orden A/B.

- improvement_observed indica que el formato posterior del mismo escenario tiene una KDF reconocida y parámetros aceptados en la muestra. automatic_closure permanece en false.
- persists y regression distinguen un fallo que continúa de uno nuevo sobre un escenario que aprobaba.
- indeterminate indica identidad ausente o ambigua, pérdida de un caso, observación insuficiente o bloqueo. Sin clave los casos de ambos informes se conservan por separado. Sus recuentos no son cantidades de defectos independientes.
- baseline_changed indica cambio de criterios o contexto. La herramienta no presupone equivalencia.

## Compatibilidad y operación

- REM o require_bound_evidence=true exige envolturas con artifact_revision, scope_id e items para listas que pasan por bound_list. Las listas históricas simples siguen disponibles en modo legado. Generar informes nuevos para REM. Los informes anteriores sin índice no sirven para consultas. Sin huella acreditada las sugerencias de modificación quedan bloqueadas.
- Los reportes M se publican desde un directorio temporal. Los hashes de report-integrity.json cubren los cinco JSON consumidos por REM. No acreditan autoría ni protegen frente a alguien que pueda reemplazar también el manifiesto. La consulta admite hasta 16 MiB por archivo, 64 MiB de lectura por solicitud y 10.000 casos por plan.
- Los ensayos activos requieren environment explícitamente isolated_test, active_tests_enabled, test_profile_ids y el mapa test_profile_checks. Ejemplo para un perfil previamente autorizado de ensayo: `test_profile_checks = { "ensayo-1" = ["M05"] }`. Mantener las restricciones de origen, métodos y sondas. Para usar las cinco consultas REM no se necesita habilitar ensayos activos.
- En Windows el descubrimiento de Syft y Grype busca syft.exe y grype.exe. Los dobles de prueba de Windows usan el compilador csc.exe de .NET Framework 4 de 64 bits. No se distribuyen binarios compilados. En Linux se mantienen las pruebas de shell anteriores. Se necesita OpenSSL para las pruebas TLS.
- Para volver a las 22 herramientas, desactivar remediation_enabled y reiniciar el servidor. Mantener require_bound_evidence=true si se desea conservar la exigencia de listas vinculadas.

## Continuidad

El primer lote corrigió la propagación de revisión a vistas, el cálculo de digest por contenido, la validación de contadores, el permiso por módulo y las omisiones JUnit. El segundo lote agrega las cuatro consultas restantes, modelos de respuesta, comparación conservadora, demostración y pruebas de portabilidad.

Próximas decisiones de aceptación:

1. Completar G03 y G04 con identidad, códigos esperados por operación y permisos por destino. Completar G05 y G06 con evidencia histórica y vínculo exacto de cada superficie.
2. Completar G07 y G08 con cancelación efectiva, redacción estructurada y acreditación de pruebas mediante marcadores y CI. Contrastar también en Linux y con aplicaciones reales autorizadas.
3. Ampliar las claves estables, predicados positivos y pruebas por tecnología. Cada módulo nuevo debe demostrar cobertura suficiente antes de admitir correlaciones.
4. Revisar manualmente las 135 guías generadas y añadir oráculos independientes para cada regla. Extender las dependencias del plan solo con relaciones verificadas. No activar cierre automático con pendientes de confianza.
