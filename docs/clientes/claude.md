# Claude · Sesión de revisión

Para Claude Code integra privacidad en .mcp.json del proyecto. Para Desktop usa docker/clientes/claude-desktop.json y el archivo de configuración de desarrollador. Reinicia Desktop después de combinar entradas.

Plantilla [claude-code.json](../../docker/clientes/claude-code.json). Verifica en el mismo contexto de Docker que el contenedor esté healthy. El cliente debe poder invocar el ejecutable docker sin una terminal interactiva. Comprueba el registro con `claude mcp list`. La verificación definitiva es una llamada con resultado localizable.

En Code separa exploración, edición y regresión. Para Desktop aporta este archivo como contexto si hace falta. Cita los archivos revisados y diferencias de cobertura. No asumas que el directorio abierto en el cliente coincide con el montaje de Docker.

## Ejercicio de comprobación con la demo

> Usa privacidad. Consulta list_validation_capabilities con target_id demo y ejecuta validate_observability_exposure con target_id demo, scope_id qa, reference_set_id demo y evidence_set_id qa. Devuelve report_id y la evidencia de M02.CANARY_LEAK. No realices cambios.

La demo debe detectar la emisión del marcador en el destino prohibido. Comprueba el informe en examples/demo/reports. Si se parte del agregado, usa reports.M02. La sugerencia se solicita con get_remediation usando el UUID de módulo y rule_id. Para diseñar pruebas utiliza el item_id que devuelve esa consulta. La falta de evidencia se conserva como pendiente.

## Diagnóstico

Comprueba perfil y montaje si aparece un objetivo desconocido. Revisa las opciones de análisis y remediación si faltan herramientas. Un cliente que no pueda leer el recurso de informe debe identificar la limitación. Evita copiar registros completos al proveedor del modelo. Para desarrollo consulta [la guía común](../mantenimiento/guia.md) y [el contexto del cliente](../../CLAUDE.md).
