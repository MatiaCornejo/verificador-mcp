# Verificador de privacidad MCP 1.0

Verificador de privacidad 1.0 es código abierto bajo la [licencia Apache 2.0](LICENSE). Esta página explica cómo usarlo. Los casos de uso con salidas reales están en [docs/casos-de-uso](docs/casos-de-uso/casos-de-uso.md) y el mapa de la documentación en [docs/README.md](docs/README.md).

<!-- usuario:inicio -->

Guías de cliente · [Gemini](docs/clientes/gemini.md) · [Claude](docs/clientes/claude.md) · [Codex](docs/clientes/agents.md) · [ChatGPT](docs/clientes/chatgpt.md)

Inspecciona código, esquemas SQL, exportaciones y registros para detectar posibles problemas de protección de datos. El servidor produce informes técnicos por módulo y propone acciones para que el equipo las revise. La evaluación jurídica y la aceptación del riesgo corresponden a las personas responsables.

**Solo Docker.** Necesitas un motor para contenedores Linux y Docker Compose con el comando `docker compose`. El ZIP incluye los archivos para construir la imagen localmente. Los clientes se conectan por entrada y salida estándar, sin puertos publicados.

[Instalar](#arranque) · [Conectar un cliente](#clientes) · [Casos de uso](#casos-de-uso) · [Validar y corregir](#uso) · [Usar tu proyecto](#proyecto) · [M01–M12](#modulos) · [Extender](#extensiones) · [Diagnóstico](#problemas)

## Documentación

| Documento | Para qué |
|---|---|
| [Casos de uso](docs/casos-de-uso/casos-de-uso.md) | Situaciones con salidas reales del MCP |
| [Configurar un proyecto](docs/GUIA_CONFIGURACION.md) | Paso a paso, de la demo a tu aplicación |
| [Entradas](docs/ENTRADAS.md) | Qué criterios y datos aporta cada nivel |
| [Evidencia](docs/EVIDENCIA.md) | Formato de las pruebas que aportas |
| [Herramientas](docs/tools/list_validation_capabilities.md) | Ficha de cada una de las 28 herramientas MCP |
| [Glosario](docs/GLOSARIO.md) | Canario, sink, ventana, huella y otros términos |

<!-- usuario:fin -->

## Qué archivos necesitas

| Archivos | Para qué sirven | Cuándo conservarlos |
|---|---|---|
| `docker-compose.yml`, `docker-compose.offline.yml` y `.dockerignore` | Definen los montajes, el aislamiento y el contexto de construcción | Para seguir los comandos de esta guía |
| `docker/Dockerfile`, `docker/entrypoint.sh`, `requirements.lock` y `src/`, `catalogs/` | Construyen la imagen con el servidor, los lectores, las reglas y los catálogos | Para construir o reconstruir la imagen |
| `docker/demo.env` y `examples/demo/` | Permiten comprobar M02 con datos sintéticos | Solo para la demo o como modelo. Guarda los informes antes de retirar la carpeta |
| `docker/clientes/` | Plantillas para conectar los asistentes | Durante la configuración del cliente elegido |
| `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` y `CHATGPT.md` | Orientan al asistente al interpretar los resultados | Opcionales según el cliente |

Este es el proyecto completo. Las pruebas, la documentación y el laboratorio se mantienen en el árbol de desarrollo y se excluyen de la imagen de ejecución. Los números de esquema, estándares y dependencias identifican sus propios formatos o ediciones. Puedes consultar la versión del producto con `docker exec verificador-mcp verificador-mcp --version` una vez iniciado.

<!-- usuario:inicio -->

## Cuándo usarlo

| Situación | Por dónde empezar | Qué comprobar |
|---|---|---|
| Primera revisión de una aplicación | `plan_verification` y `analyze_project_compliance` | Qué módulos tienen evidencia y qué falta |
| Se agregó un campo a una API | M01 y M05 | Inventario, finalidad y acceso por titular |
| Cambió la telemetría | M02 y M10 | Datos que aparecen en logs y destinos aprobados |
| Se modificó una solicitud de supresión | M07, M09 y M06 | Entrega, copias accesibles y restauración |
| Se corrigió un hallazgo | Repetir el módulo y consultar `verify_remediation` | Misma cobertura, efecto observado y posibles regresiones |

**Para probarlo en unos minutos**, sigue la sección 1 y ejecuta M02. La demo genera un fallo deliberado. Conecta tu cliente en la sección 2 para pedir una explicación y un plan de acción. Para evaluar una aplicación propia prepara las entradas de la sección 4. Abrir un repositorio en el asistente no cambia el proyecto montado en Docker.

```text
Cliente local → docker exec -i → verificador-mcp
                                ├─ /work/target.toml     perfil
                                ├─ /work/app             código de solo lectura
                                ├─ /work/references      criterios de solo lectura
                                ├─ /work/evidence        muestras de solo lectura
                                └─ /work/reports         informes persistentes
```

Aunque el contenedor trabaje sin red, el cliente puede enviar resultados al proveedor del modelo. Revisa las políticas de tu organización y usa muestras sintéticas o anonimizadas.

## Casos de uso

Cuatro situaciones con ejecuciones reales de la demo. Cada caso muestra el problema, el comando, el resultado y cómo interpretarlo.

| Caso | Pregunta | Resultado |
|---|---|---|
| [1. Dato personal en logs](docs/casos-de-uso/casos-de-uso.md#caso-1) | ¿Mi aplicación registra datos que no debería? | `fail` |
| [2. Primera revisión](docs/casos-de-uso/casos-de-uso.md#caso-2) | ¿Qué puedo comprobar y qué me falta? | `blocked` |
| [3. Corregir y comprobar](docs/casos-de-uso/casos-de-uso.md#caso-3) | ¿La corrección funcionó? | M02 pasa de `fail` a `pass` |
| [4. Falta de evidencia](docs/casos-de-uso/casos-de-uso.md#caso-4) | ¿Qué pasa sin pruebas? | `inconclusive` |

Los doce módulos sobre la demo, con su GIF cada uno, están en [docs/casos-de-uso/modulos.md](docs/casos-de-uso/modulos.md).

<a id="arranque"></a>
## 1. Construir y arrancar

Extrae **verificador-mcp-1.0-proyecto-completo.zip** y abre PowerShell o una terminal en la carpeta `verificador-mcp-1.0`, donde está `docker-compose.yml`. El paquete contiene el código interno de la imagen, los catálogos, los cuatro archivos de cliente y una demo sintética. Los comandos del README se ejecutan desde esa carpeta.

1. Inicia el motor de Docker. Si usas Docker Desktop, selecciona contenedores Linux.
2. Comprueba que el cliente Docker y el motor respondan. Comprueba también que no exista otro contenedor con el nombre reservado `verificador-mcp`.
3. Inspecciona la configuración de la demo antes de construir.

```bash
docker version
docker compose version
docker ps -a --filter name=verificador-mcp
docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml config
```

Revisa en la salida que `WORK_DIR` haya resuelto a `examples/demo`, que el directorio `reports` sea escribible y que aparezca `network_mode: none`. Las variables del shell pueden prevalecer sobre las del archivo. Si ya hay otro contenedor con el mismo nombre, identifica su propietario y su proyecto antes de continuar. [Variables de Docker Compose](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/).

El usuario de la imagen tiene UID y GID 10001 de forma predeterminada. En Linux, si no puede escribir en `reports`, configura en `docker/demo.env` los valores `HOST_UID` y `HOST_GID` de tu usuario sin privilegios antes de construir. Usa `id -u` e `id -g` para consultarlos.

```bash
docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml up -d --build
docker inspect --format "{{.State.Health.Status}}" verificador-mcp
docker exec verificador-mcp verificador-mcp --version
```

La versión esperada es `verificador-mcp 1.0`. Espera a que el estado pase de `starting` a `healthy`. La construcción inicial necesita acceso a la imagen base, paquetes del sistema y dependencias. La superposición `offline` deshabilita la red del contenedor en ejecución y la descarga de Syft, Grype y su base. No se incluye una imagen preconstruida. La demostración no necesita estos escáneres ni credenciales reales.

### Probar un módulo antes de configurar el cliente

```bash
docker exec verificador-mcp verificador-cli M02 --profile /work/target.toml --scope qa --reference demo --evidence qa
```

**Salida real de la demo**, ejecutada el 15 de diciembre de 2026. El UUID cambia en cada ejecución.

```console
$ docker inspect --format "{{.State.Health.Status}}" verificador-mcp
healthy

$ docker exec verificador-mcp verificador-cli M02 --profile /work/target.toml --scope qa --reference demo --evidence qa
{
  "report_id": "fc6be1fb-d87b-427e-a46e-c7761ccd027d",
  "check_id": "M02",
  "technical_result": "fail",
  "coverage": {
    "planned": 5,
    "executed": 5,
    "passed": 3,
    "failed": 1,
    "review_required": 1,
    "inconclusive": 0,
    "not_executed": 0
  },
  "findings": [
    "M02.PERSONAL_DATA_IN_LOG_CALL",
    "M02.CANARY_LEAK"
  ]
}
```

La demo contiene deliberadamente un marcador en un registro prohibido. **El fallo técnico es el resultado esperado**. Inspecciona el JSON incluso si el comando termina con código 0. En automatizaciones debe evaluarse el resultado y la suficiencia de la evidencia, no solo la salida del proceso.

<a id="clientes"></a>
## 2. Conectar el cliente a Docker

El comando que debe iniciar el cliente por cada conexión es:

```bash
docker exec -i verificador-mcp verificador-mcp --profile /work/target.toml
```

El primer `verificador-mcp` es el contenedor. El segundo es el programa dentro de la imagen. Usa `-i` sin `-t` para conservar la entrada estándar sin asignar una terminal. Si lanzas el comando a mano quedará esperando mensajes MCP. Ctrl+C cierra esa conexión. [Referencia de docker exec](https://docs.docker.com/reference/cli/docker/container/exec/).

En el cliente, integra solo la entrada `privacidad` de la plantilla indicada. Conserva los demás servidores y elimina cualquier definición anterior de `privacidad` que apunte a otro ejecutable. El cliente debe poder ejecutar Docker en el mismo contexto que inició el servicio. Si no localiza `docker`, usa la ruta obtenida con `(Get-Command docker).Source` en PowerShell o `command -v docker` en Bash.

| Cliente | Plantilla incluida | Destino habitual | Verificación |
|---|---|---|---|
| Gemini CLI | `docker/clientes/gemini.json` | `~/.gemini/settings.json` o `.gemini/settings.json` de proyecto | `gemini mcp list` y `/mcp` |
| Claude Code | `docker/clientes/claude-code.json` | `.mcp.json` de un proyecto de confianza | `claude mcp list` y `/mcp` |
| Claude Desktop | `docker/clientes/claude-desktop.json` | Configuración de desarrollador, archivo `claude_desktop_config.json` | Cerrar y reabrir la aplicación |
| Codex local | `docker/clientes/codex.toml` | `~/.codex/config.toml` o `.codex/config.toml` de proyecto | `codex mcp get privacidad` |

**Archivos de contexto**

Los archivos de la raíz describen cómo interpretar los resultados. Usa `GEMINI.md` con Gemini CLI, `CLAUDE.md` con Claude Code y `AGENTS.md` con Codex. Si trabajas desde otro repositorio incorpora allí las instrucciones pertinentes sin sobrescribir las del equipo. Para Claude Desktop puedes adjuntar `CLAUDE.md`. Para ChatGPT usa `CHATGPT.md` y un extracto anonimizado del informe. Ningún archivo de contexto registra el servidor por sí solo.

**Codex local**

```toml
[mcp_servers.privacidad]
command = "docker"
args = ["exec", "-i", "verificador-mcp", "verificador-mcp", "--profile", "/work/target.toml"]
startup_timeout_sec = 30
tool_timeout_sec = 180
```

**Gemini CLI y Claude Desktop**. Claude Code usa su plantilla específica con el campo adicional `"type": "stdio"`.

```json
{
  "mcpServers": {
    "privacidad": {
      "command": "docker",
      "args": [
        "exec",
        "-i",
        "verificador-mcp",
        "verificador-mcp",
        "--profile",
        "/work/target.toml"
      ]
    }
  }
}
```

En Windows el archivo de Claude Desktop está normalmente en `%APPDATA%\Claude\claude_desktop_config.json`. En macOS está en `~/Library/Application Support/Claude/claude_desktop_config.json`. Reinicia el cliente, revisa las solicitudes de autorización y comprueba que aparezca `analyze_project_compliance`.

**ChatGPT web** no inicia `docker exec` en tu equipo. Este contenedor no publica un endpoint MCP remoto. La conexión web requeriría una integración adicional autorizada con autenticación y transporte remoto. No expongas el socket Docker, los directorios de trabajo ni una consola del contenedor a Internet.

Referencias de los clientes: [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/), [Claude Code](https://code.claude.com/docs/en/mcp), [Claude Desktop](https://modelcontextprotocol.io/docs/develop/connect-local-servers), [Codex](https://developers.openai.com/codex/mcp/) y [ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt).

<a id="uso"></a>
## 3. Pedir una revisión al asistente

Primero confirma qué perfil está cargado. Puedes copiar esta solicitud en un cliente conectado a la demo.

> Usa el servidor privacidad. Llama a `list_validation_capabilities` con `target_id="demo"` y luego a `plan_verification` con ese objetivo, `reference_set_id="demo"` y `evidence_set_id="qa"`. Resume los insumos faltantes y las comprobaciones disponibles. No modifiques archivos ni ejecutes sondas.

Después solicita la inspección.

> Ejecuta `analyze_project_compliance` con los argumentos siguientes. Devuélveme los doce módulos en una tabla. Separa fallos, pendientes y casos sin ejecutar. Para cada fallo cita regla, ubicación y subinforme. No apliques cambios ni emitas una conclusión jurídica.

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "reference_set_id": "demo",
  "evidence_set_id": "qa"
}
```

La herramienta agregada acepta esos cuatro argumentos y siempre inspecciona. No acepta `mode`, `card_id` ni una ruta arbitraria. Si el asistente intenta responder sin usar la herramienta, pide el `report_id` y contrástalo con el informe local.

### Validación puntual desde el chat

> Usa privacidad y llama a `validate_observability_exposure` con `target_id="demo"`, `scope_id="qa"`, `reference_set_id="demo"`, `evidence_set_id="qa"` y `mode="inspect"`. Muéstrame el UUID, la regla, el origen y la ubicación de cada observación. No copies datos personales del evento.

La llamada individual devuelve el UUID directamente en `report_id`. Si partes del análisis del proyecto, usa `reports.M02` para llegar al mismo tipo de informe. La consola y el chat crean informes independientes.

### Elegir el nivel de análisis

| Necesidad | Herramienta MCP | Parámetro que cambia respecto al JSON anterior |
|---|---|---|
| Solo logs | `validate_observability_exposure` | Puede añadirse `mode="inspect"` |
| Una ficha o un punto | `validate_priority_card` | Añadir `card_id="F04"` y, opcionalmente, `point_ids=["F04.I06"]` |
| Un control técnico ligado a la ley | `validate_control` | Añadir `control_id="C12"` |
| Superficies por plataforma | `validate_surface_coverage` | Usar las plataformas del perfil |
| Referencias y justificaciones | `validate_control_traceability` | Opcionalmente, `mapping_ids=["TR01"]` |


### Comprobar el resultado y localizar los informes

En la demo espera 12 módulos y una decisión `blocked`. Hay una filtración deliberada y faltan evidencias para varios módulos. Consulta `cases_by_status` y `blockers` en tu ejecución. Un caso sin ejecutar no demuestra un defecto.

Busca el informe en `examples/demo/reports/<UUID>/result.json` del anfitrión. Dentro del contenedor corresponde a `/work/reports/<UUID>/result.json`. En el campo `reports` encontrarás los UUID de los módulos. Abre sus archivos `cases.json`, `context.json` y `report.md` para investigar cada hallazgo.

También puedes revisar módulos, fichas o trazabilidad sin asistente, siempre en Docker:

```bash
docker exec verificador-mcp verificador-cli M09 --profile /work/target.toml --scope qa --reference demo --evidence qa
docker exec verificador-mcp verificador-cli F04 --points F04.I06 --profile /work/target.toml --scope qa --reference demo --evidence qa
docker exec verificador-mcp verificador-cli trace --mappings TR01 --profile /work/target.toml --scope qa --reference demo --evidence qa
```

### Interpretar y verificar un cambio

| Estado | Cómo actuar |
|---|---|
| `pass` o caso `passed` | Comprobar alcance, origen, exclusiones y bloqueos antes de aceptar |
| `fail` o caso `failed` | Inspeccionar la observación y reproducirla con datos de ensayo |
| `review_required` | Una persona debe resolver la señal o el aspecto que requiere criterio |
| `inconclusive` | Aportar o corregir evidencia. No dar crédito al control |
| `not_executed` | Revisar prerrequisitos y material disponible para el caso |
| `unsupported` o `not_authorized` | Distinguir falta de soporte de una restricción deliberada del perfil |

El informe agregado muestra hasta 200 observaciones. Comprueba `truncated` y `total_findings` antes de asumir que la lista es exhaustiva. `ready_for_review` significa que el resultado está listo para revisión humana. Nunca equivale a autorización de publicación.

**Ejemplo de remediación.** Si el perfil habilita `remediation_enabled`, pide lo siguiente.

> Del último informe agregado, toma el UUID de `reports.M02`. Llama a `get_remediation` con `target_id="demo"`, `scope_id="qa"`, ese UUID como `report_id` y `rule_id="M02.CANARY_LEAK"`. Explícame cómo comprobar que el registro sigue funcionando sin emitir el marcador. No edites el código.

Usa el UUID del **módulo**, no el global. Elige `rule_id` o `item_id`, nunca ambos. Para varias tareas usa `generate_remediation_plan` con una lista `report_ids`. Después de una corrección autorizada, vuelve a ejecutar el mismo módulo con el mismo alcance y criterios. Compara con `verify_remediation` pasando `target_id`, `scope_id`, `before_report_id` y `after_report_id`. Si desaparece el archivo de logs o cambia la referencia, investiga la diferencia antes de declarar resuelto el hallazgo.


### De la sugerencia a una corrección comprobada

Supón que recibes `M02.CANARY_LEAK`. En la demo el indicador `SYNTH_demo_contact` está en `evidence/qa/events.jsonl`. La muestra del código en `app/profile.py` también registra el contacto. Confirma la ruta real que genera el evento antes de atribuirle la causa.

1. **Guarda el punto de partida.** Conserva el UUID de M02, la revisión y la ventana de la muestra. Consulta `get_remediation` como en el ejemplo anterior. Si la respuesta contiene bloqueos, recupera el contexto o la evidencia antes de proponer una corrección.
2. **Pide una propuesta concreta.** Copia el mensaje de abajo. Comprueba que el cambio conserve la información operativa necesaria y que el destinatario de los registros sea correcto.
3. **Aplica el cambio autorizado en una copia de trabajo.** Por ejemplo, registra el tipo de operación y un identificador de correlación permitido en lugar del correo. El MCP solo propone acciones. No edites el informe original ni borres el evento para simular un resultado favorable.
4. **Repite el ensayo.** Genera otra operación sintética con el mismo marcador. Comprueba que el registro esperado llegue al destino y que el marcador no aparezca. Conserva una muestra de control que sí dispare la regla. Exporta la evidencia nueva, actualiza las huellas de la revisión y de la muestra, mantén los criterios y vuelve a ejecutar M02.
5. **Compara y decide.** Solicita `verify_remediation` con los dos UUID de M02. Examina regresiones, diferencias de cobertura y bloqueos. Si cambió el destino, faltan eventos o la comparación es inconclusa, deja el hallazgo abierto. Documenta quién revisó la evidencia y su decisión.

> Usa el `item_id` devuelto para el marcador por `get_remediation`. Con ese identificador, el `report_id` de M02, `target_id="demo"` y `scope_id="qa"`, llama a `suggest_code_changes` y después a `generate_remediation_tests` con `format="cases"`. Resume el cambio, el riesgo, cómo revertirlo y las pruebas de aceptación. No modifiques archivos.

Las pruebas sugeridas son diseños. La comparación automática requiere casos identificables y comparables, como canarios de M02 por destino y ruta o escenarios identificados de `M04.FAST_HASH`. El resultado favorable de una muestra no cierra un hallazgo automáticamente.

<a id="proyecto"></a>
## 4. Preparar otro proyecto

Usa un directorio de trabajo dedicado fuera del contexto de construcción. Copia únicamente las entradas aprobadas, sin credenciales reales. La estructura de `examples/demo` sirve de modelo.

```text
mi-proyecto/
  target.toml
  app/                    copia del código y esquemas
  references/base.json    criterios y revisión aprobados
  evidence/qa/            exportaciones y eventos de ensayo
  reports/                salida persistente
```

Ejemplo de `target.toml` para inspección:

```toml
target_id = "mi-app"
repository_root = "./app"
reference_root = "./references"
evidence_input_root = "./evidence"
reports_root = "./reports"
platforms = ["web", "api"]
environment = "isolated_test"
report_scopes = ["qa"]
project_analysis_enabled = true
remediation_enabled = true
active_tests_enabled = false
```

Copia `docker/demo.env` como `docker/proyecto.env` y cambia `WORK_DIR` por la ruta absoluta de tu directorio. En Windows se admiten rutas como `C:/MCP/mi-proyecto`. No pongas ese directorio en la imagen. El archivo `.dockerignore` limita lo que se envía al constructor.

Primero guarda el trabajo y desconecta las sesiones de la demo. Cambiar de proyecto con el mismo nombre de contenedor interrumpe las conexiones activas. Revisa los montajes y recrea el servicio.

```bash
docker compose --env-file docker/proyecto.env -f docker-compose.yml -f docker-compose.offline.yml config
docker compose --env-file docker/proyecto.env -f docker-compose.yml -f docker-compose.offline.yml up -d --force-recreate
```

La configuración del cliente sigue usando `/work/target.toml`. Reinicia la conexión. En la solicitud cambia `target_id` a `mi-app`, `reference_set_id` a `base` y configura `scope_id` y `evidence_set_id` según tu perfil. Para el árbol mostrado ambos son `qa`.

### Primera revisión de tu aplicación

Si aún no tienes `references/base.json`, crea la carpeta `references` vacía antes de iniciar el contenedor. Solicita primero la plantilla. Guarda el JSON completado en el anfitrión y valida su contenido antes de interpretar hallazgos.

> Usa privacidad con `target_id="mi-app"`. Solicita `get_input_template` con `level="project"` y `checks=["M02"]`. Identifica qué destinos, marcadores y ventanas necesito definir. No inventes valores ni reutilices las huellas de la demo.

> Ya preparé la referencia. Ejecuta `validate_input_file` con `target_id="mi-app"`, `level="project"`, `reference_set_id="base"` y `checks=["M02"]`. Si la referencia es válida, consulta `plan_verification` para el mismo objetivo, referencia y módulo, con `evidence_set_id="qa"`. Indica las entradas que todavía faltan.

Para M02, el registro de la aplicación es un archivo de evidencia declarado en `M02.sinks[].path` (por ejemplo `evidence/qa/events.jsonl`). La plantilla de `get_evidence_template` solo cubre la prueba de manipulación de auditoría. Revisa la ventana temporal antes de ejecutar: sin marcas de tiempo dentro de ella, el resultado es `inconclusive`.

Con la evidencia lista en `evidence/qa/`, ejecuta la validación puntual desde el cliente o con el comando siguiente.

```bash
docker exec verificador-mcp verificador-cli M02 --profile /work/target.toml --scope qa --reference base --evidence qa
```

Consulta `reports/<UUID>/result.json` dentro del directorio de tu aplicación. Para ampliar la revisión a otros módulos completa también sus entradas.

### Ampliar el alcance sin perder trazabilidad

1. Define qué se va a observar, qué fuentes son obligatorias y quién decide la aplicabilidad. Habilita solo los módulos autorizados en `allowed_checks`.
2. Pide `get_input_template` con `target_id`, `level="project"` o `"organization"` y, si procede, `checks=["M02"]`. Completa las referencias. Una referencia de proyecto puede usar `extends` para incorporar una base organizacional sin redefinirla.
3. Pide `get_evidence_template` con `target_id`, `check="M02"`, `scope_id` y `reference_set_id`. Aporta muestras sintéticas, esquemas o resultados vinculados a la revisión. Configura `artifact_digest` y `evidence_digests` con huellas verificadas por un proceso independiente cuando corresponda.
4. Valida con `validate_input_file` y revisa `plan_verification` antes de ejecutar. Para habilitar el agregado cambia `project_analysis_enabled` a `true`, revisa los módulos permitidos y reinicia el cliente. Un módulo denegado seguirá visible y bloqueará la decisión global.
5. En cada informe distingue inspección estática (`static_inspection`), evidencia aportada (`provided_report`) y ejecución propia (`executed_by_verifier`). Una declaración de otro sistema y una medición directa tienen distinto valor probatorio.


Para esta distribución de inspección mantén las pruebas activas deshabilitadas. El contenedor de demostración no dispone de red en ejecución.

<a id="modulos"></a>
## 5. Qué comprueba cada módulo

| ID | Herramienta MCP | Entrada o efecto principal |
|---|---|---|
| M01 | [`validate_data_inventory`](docs/tools/validate_data_inventory.md) | Campos, modelos, contratos, esquemas SQL e inventario aprobado |
| M02 | [`validate_observability_exposure`](docs/tools/validate_observability_exposure.md) | Llamadas de registro, exportaciones, marcadores y ventanas temporales |
| M03 | [`validate_test_data`](docs/tools/validate_test_data.md) | Procedencia, huellas y posibles identificadores en datasets de ensayo |
| M04 | [`validate_password_storage`](docs/tools/validate_password_storage.md) | Indicios de almacenamiento, parámetros y migración de credenciales sintéticas |
| M05 | [`validate_authorization`](docs/tools/validate_authorization.md) | Roles, campos, separación entre titulares y efectos de operaciones |
| M06 | [`validate_backups_restore`](docs/tools/validate_backups_restore.md) | Respaldo, restauración, tiempos y aplicación de supresiones antes de abrir |
| M07 | [`validate_data_subject_rights`](docs/tools/validate_data_subject_rights.md) | Historial, plazos, fuentes, entrega e idempotencia de derechos |
| M08 | [`validate_purpose_prerequisites`](docs/tools/validate_purpose_prerequisites.md) | Finalidad, aprobaciones, consentimiento y tareas tras una revocación |
| M09 | [`validate_erasure_restriction`](docs/tools/validate_erasure_restriction.md) | Relaciones SQL, copias, residuos accesibles y restricciones |
| M10 | [`validate_processing_destinations`](docs/tools/validate_processing_destinations.md) | Destinos, regiones, SDK y observaciones de proveedores |
| M11 | [`validate_crypto_secrets`](docs/tools/validate_crypto_secrets.md) | TLS, secretos, cifrado y evidencia de rotación |
| M12 | [`validate_required_assessments`](docs/tools/validate_required_assessments.md) | Expedientes exigibles, EIPD, incidentes y vínculos con verificaciones |

**Límites de la inspección.** El MCP interpreta esquemas SQL y exportaciones. No ejecuta migraciones ni consulta por defecto una base activa. Solo examina los registros aportados. M03 inspecciona hasta 8 MiB por conjunto de datos. En móvil y escritorio la cobertura depende de los archivos y observaciones disponibles. No hay conexión directa a dispositivos.

El proyecto organiza las verificaciones en 27 controles C, diez fichas F y 112 puntos. ISO 27034, ISO 27001/27002 y OWASP ASVS, MASVS y TCASVS aportan referencias técnicas según la plataforma. La [Ley chilena 21.719](https://www.bcn.cl/leychile/navegar?i=1209272) es el eje del proyecto. El servidor no decide licitud, excepciones, suficiencia de una EIPD ni certificación normativa.


<!-- usuario:fin -->

<a id="extensiones"></a>
## 6. Ampliar las verificaciones dentro de la imagen

Las extensiones se integran en una copia del contexto de construcción y se prueban reconstruyendo la imagen. El directorio `src/verificador_mcp/` contiene los componentes internos del servidor. No se ejecutan desde el anfitrión.

- **Regla de ejemplo.** Para detectar una ventana sin límites en M02, declara `M02.WINDOW_DECLARED` entre las reglas de `checks/m02_observability.py`. Por cada destino prohibido compara `window.from` y `window.to`. Si falta algún extremo, informa `inconclusive`. Si el intervalo es inválido, registra la discrepancia. No otorgues un favorable por ausencia de destinos.
- **Módulo de ejemplo.** Para una hipotética M13, compara la retención configurada con `M13.max_days` de la referencia aprobada. Con un límite sintético de 30 días, comprueba 30, 45 y valor ausente. Deben dar favorable, fallo e inconcluso, respectivamente. Implementa el componente en `checks/`, regístralo en `registry.py` y actualiza los identificadores admitidos en `config.py`. M13 no forma parte de la versión 1.0.
- **Integración.** Revisa `inputs.py`, los mapas de controles y puntos, los subcriterios, las guías de remediación y los catálogos. Versiona los cambios y valida con una copia sintética del perfil.

Reconstruye con el comando `up -d --build` de la sección 1 utilizando el archivo de entorno que corresponda, reconecta el cliente y compara los informes antes y después.

<!-- usuario:inicio -->

<a id="problemas"></a>
## 7. Diagnóstico y parada

| Síntoma | Qué comprobar |
|---|---|
| Docker no responde | Motor iniciado, contexto correcto y permisos del cliente |
| Contenedor ausente o detenido | `docker ps -a --filter name=verificador-mcp` y `docker logs --tail 60 verificador-mcp` |
| El comando espera sin imprimir | En una conexión MCP es normal. Prueba la herramienta desde el cliente y evita `-t` |
| No aparece el análisis agregado | Verifica `project_analysis_enabled = true` en el perfil montado y reinicia la conexión |
| No se crean informes | Confirma permisos de escritura en el directorio montado en `/work/reports` |
| Falta evidencia | Verifica revisión, conjunto, rutas relativas y ventana temporal. No sustituyas una exportación con un archivo vacío |
| El cliente muestra el servidor pero no devuelve resultados | Comprueba el ejecutable Docker en el entorno de la aplicación y solicita una llamada real con UUID |

Para detener la demo sin eliminar informes ni volúmenes:

```bash
docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml stop
```

### Actualizar, borrar informes y desinstalar

- **Actualizar.** Sustituye los archivos por una versión nueva, repite el arranque de la sección 1 y reconecta el cliente. Los informes anteriores no cambian.
- **Borrar informes.** Elimina a mano solo las carpetas cuyo nombre es un UUID dentro de `reports` de tu proyecto. Conserva las que necesites como evidencia.
- **Desinstalar.** Detén el servicio con `docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml down`, elimina la imagen `verificador-mcp:1.0` con `docker image rm` y revisa con `docker volume ls` los volúmenes del proyecto antes de borrarlos. Tu carpeta de trabajo no se borra al desinstalar.

<!-- usuario:fin -->

## Para mantenedores

Desde una extracción verificada, estos comandos preparan las imágenes y guardan resultados en carpetas nuevas bajo `artifacts/`.

```bash
bash scripts/dev.sh collect
bash scripts/dev.sh contracts
bash scripts/dev.sh test
bash scripts/dev.sh docs-check
bash scripts/dev.sh distribution-check
bash scripts/lab.sh
```

La última orden usa la etapa de ejecución y un laboratorio sintético aislado. La comprobación de distribución no genera un ZIP. Para interpretar los resultados revisa la [línea base histórica](docs/validacion/LINEA_BASE.md).

Empieza por [Continuidad Linux](CONTINUIDAD_LINUX.md), el [estado](ESTADO_PROYECTO.md), el [plan de trabajo](PLAN_DE_TRABAJO.md), la [arquitectura](docs/arquitectura/README.md) y la [guía de mantenimiento](docs/mantenimiento/guia.md). Para contribuir revisa [CONTRIBUTING.md](CONTRIBUTING.md) y para reportar una vulnerabilidad, [SECURITY.md](SECURITY.md).

## Licencia

Copyright 2026 Matia Cornejo. Distribuido bajo la [Licencia Apache 2.0](LICENSE); consulta también [NOTICE](NOTICE). Los catálogos OWASP incluidos conservan su licencia CC BY-SA 4.0 y los resúmenes ISO no reproducen el texto de las normas.
