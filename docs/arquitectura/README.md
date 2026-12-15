# Arquitectura de ejecución y mantenimiento

El servidor registra doce herramientas a partir de registry.py y diez utilidades comunes. Con `project_analysis_enabled` se agrega el análisis integral. Con `remediation_enabled` se agregan cinco consultas de remediación. Las cuatro combinaciones se contrastan en tests/contracts/test_public.py. El recurso `report://{report_id}` se resuelve mediante reporting.read_report. No se cuenta como herramienta.

1. El cliente abre STDIO con Docker. El servidor carga el perfil y el catálogo y valida la solicitud.
2. runner.py limita la revisión a los directorios autorizados y obtiene los datos del repositorio y las entradas de referencia.
3. Cada módulo emite casos por regla. La inspección estática, la evidencia aportada y las observaciones de una prueba propia deben distinguirse.
4. aggregation.py calcula la cobertura. project.py reúne resultados, bloqueos, ubicaciones y acciones. Los subinformes conservan su propio UUID.
5. reporting.py publica el directorio de cada informe con índice de huellas. La comparación verifica integridad, alcance y contexto. No modifica el proyecto observado.

## Separación física

| Servicio | Código y archivos | Escritura |
|---|---|---|
| verificador | Imagen runtime, perfil de operador y entradas montadas en /work | Informes, temporales y volúmenes de herramientas |
| mantenimiento | Etapa development, entradas de desarrollo de solo lectura en /input y copia en /tmp/project | Temporal y resultados de una ejecución en /out |
| laboratorio | Imagen runtime, escenarios de solo lectura en /lab y cliente de ensayo montado aparte | Temporal y resultados de un único ensayo en /resultados |

El laboratorio no necesita ni monta el socket Docker. El orquestador del anfitrión invoca Docker y verifica la persistencia. El servidor se inicia en el contenedor. El contexto de construcción excluye muestras, fuentes documentales y pruebas. El contenedor de mantenimiento requiere una copia privada de confianza y no debe recibir entradas de producción.
