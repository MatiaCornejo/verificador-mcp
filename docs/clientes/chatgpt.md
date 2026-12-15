# ChatGPT · Sesión de revisión

Adjunta este contexto y un extracto anonimizado. La conexión local del proyecto se utiliza desde Codex u otro cliente compatible con STDIO. No expongas Docker a Internet.

Para obtener un informe en Linux sigue [la guía Docker](../../CONTINUIDAD_LINUX.md). Comparte solamente el identificador del módulo, regla, estado, origen, ubicación redactada y bloqueos. No adjuntes datos de titulares.

Cuando el chat no tenga acceso al entorno, identifica los resultados como evidencia aportada. Solicita el mínimo extracto anonimizado y devuelve pasos reproducibles para el operador local. No presentes una simulación como herramienta ejecutada.

## Ejercicio de comprobación con la demo

> Interpreta el resultado de M02.CANARY_LEAK del extracto adjunto. Separa el fallo técnico de la causa probable, indica la evidencia que falta y propón un control positivo y una prueba de regresión.

La demo debe detectar la emisión del marcador en el destino prohibido. Comprueba el informe en examples/demo/reports. Si se parte del agregado, usa reports.M02. La sugerencia se solicita con get_remediation usando el UUID de módulo y rule_id. Para diseñar pruebas utiliza el item_id que devuelve esa consulta. La falta de evidencia se conserva como pendiente.

## Diagnóstico

Comprueba perfil y montaje si aparece un objetivo desconocido. Revisa las opciones de análisis y remediación si faltan herramientas. Un cliente que no pueda leer el recurso de informe debe identificar la limitación. Evita copiar registros completos al proveedor del modelo. Para desarrollo consulta [la guía común](../mantenimiento/guia.md) y [el contexto del cliente](../../CHATGPT.md).
