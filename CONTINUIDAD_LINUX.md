# Continuar la validación de MCP 1.0 en Linux

Este paquete contiene un proyecto privado completo. Conserva la carpeta de origen y el ZIP sin cambios. Ejecuta los ensayos en una extracción nueva. No necesitas el entorno virtual de Windows, PowerShell ni un intérprete Python del anfitrión. Los componentes de aplicación y validación corren en Docker. Las comprobaciones de archivos y la orquestación usan Bash, coreutils y jq.

## 1. Verificar y abrir

Copia el ZIP y el archivo .sha256 al mismo directorio. Estos comandos presuponen un equipo Linux con Docker local para contenedores Linux y Compose con soporte de `--wait`. Usa tu usuario habitual sin privilegios. No trabajes sobre un sistema productivo.

```bash
umask 077
sha256sum -c verificador-mcp-1.0-proyecto-completo.zip.sha256
unzip -tq verificador-mcp-1.0-proyecto-completo.zip
mkdir -p "$HOME/mcp-ensayos"
TRABAJO="$(mktemp -d "$HOME/mcp-ensayos/integracion-XXXXXXXX")"
unzip -q verificador-mcp-1.0-proyecto-completo.zip -d "$TRABAJO"
cd "$TRABAJO/verificador-mcp-1.0"
sha256sum --check --quiet PROYECTO.sha256
sha256sum --check --quiet docs/fuentes/origen.sha256
```

Comprueba el código de salida de cada paso. Si hay diferencias antes de iniciar, vuelve a transferir el archivo afectado. El manifiesto del proyecto acredita la entrega inicial. Es normal que deje de coincidir tras editar el árbol.

```bash
command -v docker jq bash sha256sum timeout
docker context show
docker version
docker compose version
docker info --format '{{.OSType}} {{.Architecture}}'
id
docker ps -a --filter 'name=^/verificador-mcp$'
```

Si Docker apunta a un equipo remoto, los directorios de montaje podrían no corresponder a esta extracción. El laboratorio usa un proyecto exclusivo, pero el servicio de usuario reserva el nombre verificador-mcp. Las imágenes se etiquetan localmente con 1.0. Usa un contexto de pruebas dedicado si existen contenedores o etiquetas que debes preservar.

## 2. Preparar permisos y validar Compose

```bash
export HOST_UID="$(id -u)" HOST_GID="$(id -g)"
export WORK_DIR="$PWD/examples/demo"
mkdir -p artifacts "$WORK_DIR/reports"
docker compose -f compose.dev.yml config --quiet
docker compose -f compose.lab.yml config --quiet
DC=(docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml)
"${DC[@]}" config
```

En Docker convencional ejecuta con UID y GID distintos de cero. En Docker rootless o con traducción de usuarios verifica los permisos reales de las carpetas de salida. No abras permisos globales ni cambies el servicio a root. La construcción puede descargar paquetes. Los servicios de ensayo funcionan sin acceso a redes externas. Para las pruebas TLS se usa la interfaz local del propio contenedor.

## 3. Ejecutar mantenimiento

Ejecuta cada orden de forma independiente desde la raíz. Cada una registra la ubicación de un directorio nuevo `artifacts/dev-…/`. Los generadores trabajan sobre una copia temporal del árbol. Si Docker falla, conserva la salida y detén la secuencia hasta entender el motivo.

```bash
bash scripts/dev.sh collect
bash scripts/dev.sh contracts
bash scripts/dev.sh distribution-check
bash scripts/dev.sh test
bash scripts/dev.sh docs-check
bash scripts/dev.sh validation
```

| Acción | Verificación y salidas |
|---|---|
| collect | Comprueba la recolección dentro de la imagen de desarrollo. Consulta run.log |
| contracts | Verifica perfiles, contratos, catálogos y ejemplos. Guarda contracts.xml |
| distribution-check | Comprueba la separación de etapas y el rechazo de entradas prohibidas sin producir una distribución |
| test | Ejecuta el conjunto completo, incluidas las pruebas de contratos y distribución. Guarda junit.xml y build-manifest.json. El código de salida refleja los fallos |
| docs-check | Contrasta plantillas, fichas, contratos y estándares. Deposita candidatos y diferencias.json. Una diferencia requiere revisión antes de incorporar el archivo |
| validation | Ejecuta escenarios y genera los expedientes por módulo y consolidado en validacion/. No sobrescribe docs/ |

Para reproducir un área de forma aislada:

```bash
bash scripts/dev.sh test tests/unit/test_regresiones.py
bash scripts/dev.sh test tests/remediation
bash scripts/dev.sh test tests/validation -k M07
bash scripts/dev.sh validation M07
bash scripts/dev.sh examples
bash scripts/dev.sh demo-credenciales
bash scripts/dev.sh demo-contexto
```

Un manifiesto de una selección parcial solo cubre esa selección. Conserva por separado el resultado de la ejecución completa. Revisa las omisiones por plataforma, los errores de colección y los registros `rule_assertion`. En Windows se omitió una prueba de creación de enlace simbólico. Confirma su ejecución en Linux. La prueba de junction específica de Windows puede quedar omitida en Linux.

## 4. Laboratorio integral de la imagen de ejecución

```bash
bash scripts/lab.sh
```

El orquestador construye la etapa runtime, crea un proyecto Compose aislado, comprueba la versión, los montajes y la red, y negocia una sesión MCP por `docker exec -i`. El perfil del laboratorio expone 23 herramientas porque no habilita remediación. Comprueba la versión del producto mediante una consulta. La campaña usa un cliente interno en el mismo contenedor para comparar ejecuciones por STDIO. No monta el socket Docker.

| Escenario | Qué debe ocurrir |
|---|---|
| base | Doce resultados técnicos favorables. El agregado queda inconcluso por falta de material obligatorio |
| canario | Solo M02 cambia de resultado al introducir el marcador en el log prohibido |
| defectos | M01 requiere revisión y M02–M12 fallan por reglas concretas. Cada defecto debe tener una acción |
| ausente | Ningún módulo concede un favorable ni declara evidencia suficiente |

Cada escenario se repite tres veces. Se esperan 156 llamadas de análisis y 300 informes con UUID diferentes. El agregado y los doce informes individuales de la misma entrada deben coincidir en estado y en reglas, orígenes y estados de casos. La decisión debe permanecer bloqueada y la conclusión jurídica indeterminada. Se comprueban las huellas de las entradas y se contrastan en SQLite observaciones de M06, M07 y M09. Son observaciones sintéticas. No acreditan una base activa de un tercero.

Busca la ruta `artifacts/lab-…/` indicada al iniciar. Exige código de salida cero y `validacion-host.txt` tras retirar el contenedor. Un resumen interno pasado por sí solo no demuestra persistencia. Para identificar diferencias:

```bash
LAB="$(ls -dt artifacts/lab-*/ | head -n1)"
jq '{status,image_id,error,runs:[.runs[]|{scenario,iteration,status,error,project_id}]}' "$LAB"/resumen-*.json
wc -l "$LAB/ids.txt"
cat "$LAB/validacion-host.txt"
```

Si falla antes de crear el resumen, inspecciona build.log, stdio.log y campaign.log según el último paso alcanzado. Si se interrumpe el anfitrión, revisa el proyecto Compose identificado por el UUID de la ejecución antes de retirar recursos. No uses purgas globales.

## 5. Cliente de usuario y demostración

En la misma sesión de Bash de la sección 2, comprueba que el nombre reservado está libre. El perfil de usuario habilita las 28 herramientas. La demo contiene evidencia incompleta y un marcador deliberado.

```bash
"${DC[@]}" up -d --build --wait
docker exec verificador-mcp verificador-mcp --version
docker exec verificador-mcp verificador-cli M02 --profile /work/target.toml --scope qa --reference demo --evidence qa > artifacts/m02.json
jq -e '.technical_result=="fail" and (.findings|index("M02.CANARY_LEAK")!=null)' artifacts/m02.json
RID="$(jq -er '.report_id | select(test("^[a-f0-9-]{36}$"))' artifacts/m02.json)"
jq -e '.execution_status=="completed" and .legal_conclusion=="not_determined"' "$WORK_DIR/reports/$RID/result.json"
```

El fallo técnico del marcador es esperado. Un proceso fallido, una respuesta sin informe o un resultado técnico favorable requieren investigación. Conecta el cliente según el [README](README.md), solicita el agregado, lee `reports.M02` y consulta la sugerencia. Usa el UUID del módulo. Los informes de consola y del cliente son independientes. El recurso MCP `report://{report_id}` permite leer el resultado por UUID en clientes compatibles. No ejecutes propuestas de cambio sin autorización.

```bash
"${DC[@]}" stop verificador
test -s "$WORK_DIR/reports/$RID/result.json"
```

La parada conserva el nombre del contenedor. Si se requiere liberarlo, confirma el proyecto con `"${DC[@]}" ps -a` y usa `"${DC[@]}" down` solo en este proyecto. Mantén el directorio de evidencias.

## 6. Qué comunicar al retomar

Registra fecha, arquitectura, Docker, Compose, hash de la imagen, comando, código de salida, recuento de casos, omisiones explicadas, bloqueos, UUID y divergencias. Los directorios de artefactos pueden contener rutas y observaciones privadas. Comparte únicamente extractos revisados.

> Estamos trabajando en Verificador MCP 1.0. Lee ESTADO_PROYECTO.md, PLAN_DE_TRABAJO.md y docs/mantenimiento/guia.md. La restauración está hecha. Ejecuta el procedimiento de CONTINUIDAD_LINUX.md sobre una copia verificada con Docker. Conserva los fallos observados y separa resultados históricos de resultados Linux. No emitas una distribución para usuarios sin petición expresa. No ejecutes el MCP ni las pruebas directamente en el anfitrión.

