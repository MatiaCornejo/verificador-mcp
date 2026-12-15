# Estado de integración · Verificador MCP 1.0

14 de diciembre de 2026. Árbol completo para traslado privado y mantenimiento. Los originales se conservaron separados. El archivo entregado incluye el contexto de construcción, sin imagen preconstruida.

## Qué se integró

- Una fuente en `src/verificador_mcp/` para el servidor, CLI, remediaciones y mantenimiento. Un catálogo principal en `catalogs/`. Dos etapas Docker con dependencias separadas.
- 484 archivos originales de `compliance-security/`, antecedentes normativos y los dos archivos de tesis que identifica el catálogo. Se verifican con `docs/fuentes/origen.sha256`.
- Manual, especificación, entradas, esquemas, plantillas, fichas de las 28 herramientas y guías para los cuatro asistentes. Los textos históricos se identifican como antecedentes. El catálogo conserva las ediciones técnicas.
- Se integraron los 132 archivos de prueba recuperados y se añadieron comprobaciones de contratos, fuentes, distribución y laboratorio. Las pruebas de integridad, inspección y regresiones ahora tienen nombre funcional. Las credenciales, contexto y proyecto de ejemplo se encuentran en `examples/credenciales`, `examples/contexto` y `examples/demo`.
- Se repararon cuatro JSON de evaluación y restauración y se normalizaron registros de procedencia, decisiones y credenciales. Las muestras good y bad son entradas de análisis. No se deben ejecutar como aplicaciones.
- El laboratorio tiene cuatro escenarios sintéticos, tres repeticiones, comprobaciones de identidad de imagen, transporte y persistencia. El orquestador de Linux usa Bash y Docker. Los informes se separan por ejecución.
- La política de distribución incluye una lista permitida y ensayos de selección. No se ha producido una distribución para usuarios.

## Qué está comprobado

Se verificaron las huellas de la copia de mantenimiento y las fuentes de tesis. Las comprobaciones estáticas y de transporte se documentan en [la verificación del paquete](VERIFICACION.md). El inventario de integración de la raíz no declara pruebas superadas. El manifiesto de ejecución se genera al finalizar la batería de Docker.

## Estado al 15 de diciembre de 2026: candidata a v1.0

Campaña ejecutada en Docker sobre linux/amd64. Cubre la construcción, la suite, docs-check, la validación de los 12 módulos, el laboratorio, la demo de usuario por STDIO, la remediación completa y un ensayo de release sin ZIP. Detalle y evidencias en [la campaña Linux](docs/validacion/CAMPANA_LINUX.md). Los resultados históricos de Windows siguen separados en [la línea base](docs/validacion/LINEA_BASE.md).

- **Suite:** 1.405 casos, 0 fallidos, 0 errores y 1 omitido (junction de Windows).
- **Cobertura:** 136/136 reglas con par y 112/112 puntos con todas sus reglas probadas.
- **Validación:** 566 escenarios, 0 pases indebidos. La única brecha es M04-V30, que es un límite aceptado.
- **Métricas de cierre:** 0 falsos favorables, 0 falsos positivos y 0 omisiones frente a los escenarios del SPEC.
- **Cambios de producto:** se corrigieron once pases vacuos y se ajustaron estados por regla. Las cinco reglas cuya sonda no produce su `kind` se declaran como evidencia aportada. Las versiones de detector subieron. Todo consta en las [decisiones](docs/decisiones/README.md) y en el [registro de cambios](CHANGELOG.md).
- **Licencia:** Apache-2.0, Copyright 2026 Matia Cornejo.
- **Mecanismo de release:** `bash packaging/release.sh`, ensayado sin generar ZIP.

Pendiente para cerrar la v1.0:
- **Revisión humana de los mapeos (Y05):** se hace con [la hoja de revisión](docs/validacion/REVISION_MAPEOS.md). Hoy los mapeos siguen en `agent_proposed`.
- **Capítulo de validación de la memoria:** revisión del borrador.
- **Release:** autorización expresa para `--confirm 1.0`.

Siguen siendo humanas las decisiones jurídicas y la aceptación del riesgo. El contraste SQLite del laboratorio no equivale a un adaptador de aplicación productiva. No se alteró el texto de las fuentes normativas. Las brechas que quedan para la 1.1 están en [brechas frente al SPEC](docs/validacion/BRECHAS_SPEC.md).

## Continuación

1. [Verificar y ejecutar en Linux](CONTINUIDAD_LINUX.md).
2. [Revisar prioridades y criterios de salida](PLAN_DE_TRABAJO.md).
3. [Mantener módulos y documentación](docs/mantenimiento/guia.md).
4. [Consultar las decisiones de integración](docs/decisiones/README.md).

La integridad de transferencia se comprueba con PROYECTO.sha256. No regenere ese índice sobre una copia dañada para ocultar una diferencia.
