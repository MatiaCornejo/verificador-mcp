# Política y generación de la distribución de usuario

No publicar ni generar una distribución como consecuencia de construir, ejecutar o probar. El árbol del proyecto es de mantenimiento. La distribución de usuario solo se genera con una orden expresa y una confirmación de versión. El producto se publica bajo la licencia Apache 2.0 (`LICENSE` y `NOTICE` de la raíz) y solo para `linux/amd64`.

## Generar

```bash
bash packaging/release.sh --dry-run                 # ensayo completo; no escribe el ZIP
bash packaging/release.sh --confirm 1.0             # genera dist/verificador-mcp-1.0.zip y .zip.sha256
bash packaging/release.sh --confirm 1.0 --out DIR   # otro directorio de salida
```

`release.sh` ejecuta, en este orden, y se detiene ante el primer fallo:

1. Comprueba la versión en `pyproject.toml`, el Dockerfile y `allowlist.json`, la plataforma del motor y que la salida no exista.
2. Ejecuta la suite completa (`scripts/dev.sh test`), `docs-check` y el laboratorio (`scripts/lab.sh`) construyendo la etapa runtime con UID y GID 10001. El laboratorio ejecuta esa imagen con el usuario del anfitrión. El resumen de requisitos exige cero fallos y errores, material generado coherente, laboratorio `passed` y la misma identidad de imagen.
3. Comprueba plataforma, UID 10001 e identidad de la imagen exportada con `docker save`. Obtiene el inventario de terceros dentro de la propia imagen (`inventory.py`).
4. Ensambla el candidato en un directorio temporal fuera del proyecto (`build_release.py`, dentro de la imagen de desarrollo y con el proyecto en solo lectura) y lo verifica (`verify.py`).
5. Prueba de humo con el contenido empaquetado: `docker load`, proyecto Compose y contenedor propios (`verificador-mcp-smoke-…`), M02 de la demo con `M02.CANARY_LEAK`, informe persistido y sesión STDIO con 28 herramientas. Retira solo ese proyecto. Nunca usa el nombre `verificador-mcp`.
6. Registra la evidencia en `release-manifest.json`, recalcula `SHA256SUMS` y verifica de nuevo.
7. Solo con `--confirm 1.0` crea un ZIP determinista con la carpeta `verificador-mcp-1.0/` y su `.sha256`. No sobrescribe una distribución existente.

Los registros quedan en `artifacts/release-<uuid>/`. `--assemble-only DIR` es una herramienta interna para revisar el material: construye la imagen y ensambla, verifica y prueba el candidato sin ejecutar los requisitos previos ni crear el ZIP. Su resultado no es publicable.

## Contenido

`allowlist.json` define la selección. En la raíz solo se admiten `START.md`, `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.txt`, `compose.yml`, `config.example.env`, `perfil.example.toml`, `image.tar`, `release-manifest.json` y `SHA256SUMS`, más las carpetas `clientes/`, `contexto/`, `docs/`, `plantillas/`, `esquemas/`, `demo/` y `fuente/`. Cada archivo del árbol debe coincidir con un patrón de `tree` y ninguno con `forbidden_tree`.

| Destino | Origen |
|---|---|
| `START.md` | Bloques `<!-- usuario:inicio -->`…`<!-- usuario:fin -->` del README con `docker load` en lugar de construir |
| `contexto/` | Bloques de usuario de AGENTS, CLAUDE, GEMINI y CHATGPT |
| `docs/`, `docs/guias/`, `docs/herramientas/` | GUIA_CONFIGURACION, ENTRADAS, EVIDENCIA, ARTICULOS_RELEVANTES, guías de cliente y fichas de herramientas, sin avisos ni enlaces de mantenimiento |
| `clientes/`, `plantillas/`, `esquemas/`, `demo/` | `docker/clientes`, `templates` (sin borradores), `schemas` y `examples/demo` sin informes |
| `fuente/` | `src/verificador_mcp` (sin `manifest.py`), `catalogs`, Dockerfile, entrypoint, `requirements.lock`, LICENSE y NOTICE |
| `compose.yml` | Imagen local sin `build`, sin red, solo lectura, `CONTAINER_NAME` y `HOST_UID` configurables |
| `perfil.example.toml` | Análisis agregado y remediación habilitados |
| `THIRD_PARTY_NOTICES.txt` | Inventario real de la imagen, atribución OWASP CC BY-SA 4.0 y aviso de resúmenes ISO |

Los textos de mantenimiento se excluyen. Para cambiar qué parte del README o de los archivos de contexto llega al usuario, mueve los marcadores; no dupliques texto. `compliance-security/`, la tesis, las pruebas, los generadores y la validación histórica nunca se distribuyen.

## Verificar un candidato existente

`verify.py` comprueba la selección, el árbol, `SHA256SUMS`, la ausencia de referencias de desarrollo y de enlaces rotos en los `.md`, y el contenido de `image.tar` (etiqueta, plataforma, versión, UID 10001, rutas excluidas y archivos de ejecución obligatorios, aplicando los whiteouts de las capas). Con la imagen de desarrollo construida:

```bash
docker run --rm --network none --read-only --mount type=bind,src="$PWD/packaging",dst=/policy,readonly --mount type=bind,src=/ruta/candidato,dst=/candidate,readonly --entrypoint /usr/local/bin/python verificador-mcp-dev:1.0 /policy/verify.py
```

El verificador no acredita la procedencia de una imagen ni sustituye una firma. Revisar los permisos de redistribución de los materiales antes de publicar. No montar el socket Docker en los contenedores. Este directorio no se incorpora al producto distribuido. `bash scripts/dev.sh distribution-check` ensaya la política y el generador sin Docker interno ni ZIP real.
