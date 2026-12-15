# Codex · Sesión de revisión

Integra la sección mcp_servers.privacidad en ~/.codex/config.toml o en la configuración de proyecto de confianza. Conserva las demás secciones.

Plantilla [codex.toml](../../docker/clientes/codex.toml). Verifica en el mismo contexto de Docker que el contenedor esté healthy. El cliente debe poder invocar el ejecutable docker sin una terminal interactiva. Comprueba el registro con `codex mcp get privacidad`. La verificación definitiva es una llamada con resultado localizable.

Antes de editar identifica el cambio mínimo, revisa el estado local y conserva las modificaciones del equipo. No reemplaces el árbol por una carpeta de distribución. Haz coincidir la revisión del informe con los archivos que vas a modificar.

## Ejercicio de comprobación con la demo

> Usa privacidad. Consulta list_validation_capabilities con target_id demo y ejecuta validate_observability_exposure con target_id demo, scope_id qa, reference_set_id demo y evidence_set_id qa. Devuelve report_id y la evidencia de M02.CANARY_LEAK. No realices cambios.

La demo debe detectar la emisión del marcador en el destino prohibido. Comprueba el informe en examples/demo/reports. Si se parte del agregado, usa reports.M02. La sugerencia se solicita con get_remediation usando el UUID de módulo y rule_id. Para diseñar pruebas utiliza el item_id que devuelve esa consulta. La falta de evidencia se conserva como pendiente.

## Diagnóstico

Comprueba perfil y montaje si aparece un objetivo desconocido. Revisa las opciones de análisis y remediación si faltan herramientas. Un cliente que no pueda leer el recurso de informe debe identificar la limitación. Evita copiar registros completos al proveedor del modelo. Para desarrollo consulta [la guía común](../mantenimiento/guia.md) y [el contexto del cliente](../../AGENTS.md).
