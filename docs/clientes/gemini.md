# Gemini CLI · Sesión de revisión

Combina mcpServers.privacidad en ~/.gemini/settings.json o en .gemini/settings.json del proyecto. Conserva los otros servidores.

Plantilla [gemini.json](../../docker/clientes/gemini.json). Verifica en el mismo contexto de Docker que el contenedor esté healthy. El cliente debe poder invocar el ejecutable docker sin una terminal interactiva. Comprueba el registro con `gemini mcp list`. La verificación definitiva es una llamada con resultado localizable.

Inspecciona las herramientas en /mcp y distingue capacidades disponibles de permisos del perfil. Antes de proponer cambios en una regla, identifica su escenario de validación y el método de inspección. Resume el impacto por módulo, punto y control.

## Ejercicio de comprobación con la demo

> Usa privacidad. Consulta list_validation_capabilities con target_id demo y ejecuta validate_observability_exposure con target_id demo, scope_id qa, reference_set_id demo y evidence_set_id qa. Devuelve report_id y la evidencia de M02.CANARY_LEAK. No realices cambios.

La demo debe detectar la emisión del marcador en el destino prohibido. Comprueba el informe en examples/demo/reports. Si se parte del agregado, usa reports.M02. La sugerencia se solicita con get_remediation usando el UUID de módulo y rule_id. Para diseñar pruebas utiliza el item_id que devuelve esa consulta. La falta de evidencia se conserva como pendiente.

## Diagnóstico

Comprueba perfil y montaje si aparece un objetivo desconocido. Revisa las opciones de análisis y remediación si faltan herramientas. Un cliente que no pueda leer el recurso de informe debe identificar la limitación. Evita copiar registros completos al proveedor del modelo. Para desarrollo consulta [la guía común](../mantenimiento/guia.md) y [el contexto del cliente](../../GEMINI.md).
