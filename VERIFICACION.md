# Verificación previa al traslado

**Alcance.** Se analizaron archivos y contratos estáticamente. No se inició el MCP fuera de Docker. No se dispone del motor en el equipo de preparación. Los resultados funcionales son pendientes y se medirán en Linux.

| Comprobación | Resultado |
|---|---|
| Entradas de la copia de mantenimiento contrastadas con su índice | 874 |
| Archivos de compliance-security idénticos byte por byte al ZIP original | 484 |
| Archivos de fuentes fijados en docs/fuentes/origen.sha256 | 492 |
| Catálogos de estándares contrastados con su manifiesto | 8 |
| Fuentes de tesis contrastadas contra el catálogo principal | 2 |
| Archivos de pruebas test_*.py recuperados y añadidos | 36 recuperados y 3 añadidos |
| Módulos, reglas y acciones de remediación | 12 módulos, 136 reglas con acción asociada |
| Fichas técnicas bajo docs/tools | 28 nombres contrastados con el registro y los decoradores |
| Plantillas de conexión | 4 con el mismo comando Docker STDIO |
| Contratos conservados | 9 técnicos y 10 de remediación |
| Sintaxis de código y datos fuera de compliance-security | 160 archivos de código analizados sin importar el servidor, 152 JSON, 11 TOML y 4 YAML |
| Sintaxis de automatizaciones | 5 archivos de shell y 22 bloques Bash de la documentación de raíz |
| Ejemplos | Huellas de los tres árboles con revisión fijada, muestras CSV y par base/canario verificadas |

Los archivos de código incluyen entradas sintéticas. Los archivos bajo tests incluyen datos, utilidades y campañas y no equivalen a un conteo de pruebas aprobadas. La sintaxis YAML no sustituye docker compose config. Se comprobó el circuito de entrada y salida del orquestador con respuestas ficticias en Bash, sin negociación MCP real.

El manifiesto PROYECTO.sha256 cubre todos los archivos de esta entrega salvo el propio índice. El archivo externo con sufijo .zip.sha256 comprueba el paquete completo. Ninguno de los dos sustituye una firma del editor.

## Verificación funcional en Linux

Ejecutada el 15 de diciembre de 2026 en Docker sobre linux/amd64. Se comprobaron:
- la instalación de dependencias y el enlace con el SDK;
- el registro dinámico de las 23 y 28 herramientas;
- el flujo de informes y la remediación;
- la repetibilidad y la persistencia del laboratorio;
- la correspondencia de las guías con la ejecución real.

Resultados, correcciones y evidencias en [la campaña Linux](docs/validacion/CAMPANA_LINUX.md). Este documento conserva la verificación estática previa al traslado, que no se sustituye. `PROYECTO.sha256` acredita la entrega inicial y no coincide con el árbol tras las correcciones de la campaña, como estaba previsto.
