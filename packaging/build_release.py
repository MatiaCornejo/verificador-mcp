"""Ensamblador del candidato de distribución de usuario (verificador-mcp 1.0).

Se ejecuta dentro de la imagen de desarrollo, con el proyecto montado en solo lectura. Lo invoca
packaging/release.sh; no decide por sí mismo publicar. Subcomandos:

  assemble --root R --out DIR --image-tar T --inventory I --gates G   prepara la carpeta candidata
  seal     --candidate DIR --gates G                                 actualiza evidencias y SHA256SUMS
  zip      --candidate DIR --out ZIP                                 empaqueta de forma determinista
  gates    --junit X --lab-summary S [...]                           resume la evidencia de los requisitos

El ZIP solo se crea cuando release.sh recibe la confirmación expresa.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import shutil
import sys
import zipfile
from pathlib import Path

POLICY = json.loads(Path(__file__).with_name("allowlist.json").read_bytes())
PRODUCT, VERSION = POLICY["product"], POLICY["version"]
FOLDER = f"{PRODUCT}-{VERSION}"
BEGIN, END = "<!-- usuario:inicio -->", "<!-- usuario:fin -->"
LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")
BANNER = "> Referencia de mantenimiento recuperada"
ZIP_DATE = (1980, 1, 1, 0, 0, 0)

# Sustituciones aplicadas a toda la documentación copiada (orden significativo).
COMMON = [
    ("docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml",
     "docker compose --env-file config.example.env -f compose.yml"),
    ("docker compose --env-file docker/proyecto.env -f docker-compose.yml -f docker-compose.offline.yml",
     "docker compose --env-file proyecto.env -f compose.yml"),
    ("`docker/demo.env` como `docker/proyecto.env`", "`config.example.env` como `proyecto.env`"),
    ("`docker/demo.env`", "`config.example.env`"),
    (" up -d --build --wait", " up -d --wait"),
    (" up --build -d --wait", " up -d --wait"),
    (" up -d --build", " up -d"),
    ("docker/clientes/", "clientes/"),
    ("examples/demo", "demo"),
    ("`templates/", "`plantillas/"),
    ("`catalogs/standards/`", "`fuente/catalogs/standards/`"),
    ("`src/verificador_mcp/", "`fuente/src/verificador_mcp/"),
]

# Ajustes de START.md: el usuario recibe una imagen preconstruida, no el contexto de construcción.
START = [
    ("[Extender](#extensiones) · ", ""),
    ("El ZIP incluye los archivos para construir la imagen localmente.",
     "El ZIP incluye la imagen preconstruida para linux/amd64 (`image.tar`)."),
    ("## 1. Construir y arrancar", "## 1. Cargar y arrancar"),
    ("Extrae **verificador-mcp-1.0-proyecto-completo.zip**", "Extrae **verificador-mcp-1.0.zip**"),
    ("donde está `docker-compose.yml`. El paquete contiene el código interno de la imagen, los catálogos, los cuatro archivos de cliente y una demo sintética. Los comandos del README se ejecutan desde esa carpeta.",
     "donde está `compose.yml`. El paquete contiene la imagen preconstruida, los cuatro archivos de cliente, la documentación de uso, el código fuente y una demo sintética. Los comandos de esta guía se ejecutan desde esa carpeta."),
    ("3. Inspecciona la configuración de la demo antes de construir.",
     "3. Carga la imagen e inspecciona la configuración de la demo antes de arrancar."),
    ("docker ps -a --filter name=verificador-mcp\ndocker compose --env-file config.example.env -f compose.yml config",
     "docker ps -a --filter name=verificador-mcp\ndocker load -i image.tar\ndocker compose --env-file config.example.env -f compose.yml config"),
    ("de tu usuario sin privilegios antes de construir.",
     "de tu usuario sin privilegios antes de arrancar. El servicio se ejecuta con ese UID y GID."),
    ("La construcción inicial necesita acceso a la imagen base, paquetes del sistema y dependencias. La superposición `offline` deshabilita la red del contenedor en ejecución y la descarga de Syft, Grype y su base. No se incluye una imagen preconstruida.",
     "La imagen se carga desde `image.tar` sin acceso a Internet. El contenedor se ejecuta sin red (`network_mode: none`) y no descarga Syft, Grype ni su base."),
    ("Usa un directorio de trabajo dedicado fuera del contexto de construcción.",
     "Usa un directorio de trabajo dedicado fuera de esta carpeta."),
    ("No pongas ese directorio en la imagen. El archivo `.dockerignore` limita lo que se envía al constructor.",
     "No pongas ese directorio dentro de la carpeta de distribución."),
    ("Los archivos de la raíz describen", "Los archivos de `contexto/` describen"),
]

# Líneas de la documentación que solo aplican a quien modifica el código.
DEVELOPMENT_ONLY = ["Cambié `src/` y no se nota"]

GUIDES = [
    (re.compile(r"Para desarrollo consulta \[la guía común\]\([^)]*\) y "), "Consulta "),
]

HEADER = """# Verificador de privacidad MCP {version}

Distribución para usuarios. Contiene la imagen Docker preconstruida (linux/amd64), la configuración de ejemplo, las plantillas de conexión de los asistentes, la documentación de uso, una demo sintética y el código fuente. Se publica bajo la [Licencia Apache 2.0](LICENSE). Los componentes de terceros y sus licencias se detallan en [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

| Ruta | Contenido |
|---|---|
| `image.tar` | Imagen `verificador-mcp:{version}`. Se carga con `docker load -i image.tar` |
| `compose.yml`, `config.example.env` | Servicio sin red, sistema de archivos de solo lectura y sin puertos publicados |
| `perfil.example.toml` | Perfil de proyecto con análisis agregado y remediación habilitados (28 herramientas) |
| `clientes/` | Plantillas de conexión para Claude Code, Claude Desktop, Codex y Gemini CLI |
| `contexto/` | Instrucciones para cada asistente (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `CHATGPT.md`) |
| `docs/` | [Configuración](docs/GUIA_CONFIGURACION.md), [entradas](docs/ENTRADAS.md), [evidencia](docs/EVIDENCIA.md), [artículos de la ley](docs/ARTICULOS_RELEVANTES.md), guías por cliente y fichas de las 28 herramientas |
| `plantillas/`, `esquemas/` | Plantillas de referencias y contratos JSON de entrada y salida |
| `demo/` | Proyecto sintético para comprobar M02 |
| `fuente/` | Código fuente y Dockerfile de la etapa de ejecución |
| `release-manifest.json`, `SHA256SUMS` | Identidad de la imagen, evidencias de validación y huellas de todos los archivos |

Comprueba la integridad antes de usar el paquete con `sha256sum --check SHA256SUMS` desde esta carpeta.

**Nombre del contenedor.** El servicio se llama `verificador-mcp` por omisión. Si ya existe otro contenedor con ese nombre, define `CONTAINER_NAME` en tu archivo de entorno y cambia el mismo nombre en la plantilla de tu cliente.

**Remediación.** El perfil de ejemplo y la demo habilitan `remediation_enabled = true`. Las cinco consultas de remediación solo proponen acciones y pruebas; nunca modifican el proyecto. Para un uso exclusivamente de detección cambia el valor a `false` y reinicia la conexión del cliente.

**Código fuente.** Para reconstruir la imagen desde `fuente/` usa `docker build -f docker/Dockerfile --target runtime -t verificador-mcp:{version} .` dentro de esa carpeta. El resultado puede diferir de la imagen incluida si cambian los paquetes de la imagen base.

"""

PROFILE = """# Perfil de ejemplo de verificador-mcp {version}. Copia este archivo como target.toml en tu directorio de trabajo.
# No incluyas credenciales. Las rutas son relativas al perfil dentro del contenedor (/work).
target_id = "mi-app"
repository_root = "./app"
reference_root = "./references"
evidence_input_root = "./evidence"
reports_root = "./reports"
platforms = ["web", "api"]
environment = "isolated_test"
report_scopes = ["qa"]
project_analysis_enabled = true
# La remediación queda habilitada: propone acciones y pruebas, nunca edita el proyecto.
remediation_enabled = true
active_tests_enabled = false
test_profile_ids = []
"""

ENV = """# Copia este archivo (por ejemplo como proyecto.env) y ajusta los valores.
# Directorio de trabajo con target.toml, app/, references/, evidence/ y reports/.
WORK_DIR=./demo
# Nombre del contenedor. Cámbialo también en la plantilla de tu cliente si lo modificas.
CONTAINER_NAME=verificador-mcp
# En Linux usa el UID y GID de tu usuario sin privilegios (id -u / id -g) para escribir en reports/.
# HOST_UID=1000
# HOST_GID=1000
"""

COMPOSE = """# verificador-mcp {version} · distribución de usuario. Usa la imagen cargada con `docker load -i image.tar`.
services:
  verificador:
    image: verificador-mcp:{version}
    pull_policy: never
    container_name: ${{CONTAINER_NAME:-verificador-mcp}}
    user: "${{HOST_UID:-10001}}:${{HOST_GID:-10001}}"
    restart: unless-stopped
    init: true
    network_mode: none
    healthcheck:
      test: ["CMD", "test", "-f", "/tmp/ready"]
      interval: 5s
      retries: 12
      start_period: 30s
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      GRYPE_DB_UPDATE: "false"
      INSTALL_SCANNERS: "false"
    volumes:
      - ${{WORK_DIR:-./demo}}/target.toml:/work/target.toml:ro
      - ${{WORK_DIR:-./demo}}/app:/work/app:ro
      - ${{WORK_DIR:-./demo}}/references:/work/references:ro
      - ${{WORK_DIR:-./demo}}/evidence:/work/evidence:ro
      - ${{WORK_DIR:-./demo}}/reports:/work/reports
      - tools:/tools
      - grype-db:/grype-db

volumes:
  tools:
  grype-db:
"""


def user_sections(text: str) -> str:
    """Concatena los bloques marcados para usuarios. Falla si los marcadores están desequilibrados."""
    blocks, rest = [], text
    while BEGIN in rest:
        _, _, rest = rest.partition(BEGIN)
        block, found, rest = rest.partition(END)
        if not found:
            raise ValueError("Marcador usuario:fin ausente")
        blocks.append(block.strip("\n"))
    if END in rest or not blocks:
        raise ValueError("Marcadores de usuario ausentes o desequilibrados")
    return "\n\n".join(blocks) + "\n"


def file_map(root: Path) -> dict[str, str]:
    """Origen relativo en el proyecto → destino relativo en el candidato (solo archivos copiados)."""
    m: dict[str, str] = {"README.md": "START.md", "LICENSE": "LICENSE", "NOTICE": "NOTICE"}
    for name in POLICY["context_files"]:
        m[name] = f"contexto/{name}"
    for doc in POLICY["user_docs"]:
        m[doc] = f"docs/{posixpath.basename(doc)}"
    for path in sorted((root / "docs/clientes").glob("*.md")):
        m[f"docs/clientes/{path.name}"] = f"docs/guias/{path.name}"
    for path in sorted((root / "docs/tools").glob("*.md")):
        m[f"docs/tools/{path.name}"] = f"docs/herramientas/{path.name}"
    for path in sorted((root / "docs/casos-de-uso").rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            m[rel] = rel
    for path in sorted((root / "docker/clientes").iterdir()):
        if path.is_file():
            m[f"docker/clientes/{path.name}"] = f"clientes/{path.name}"
    for path in sorted((root / "templates").glob("*.json")):
        if not path.name.endswith(".borrador.json"):
            m[f"templates/{path.name}"] = f"plantillas/{path.name}"
    for sub in ("technical", "remediation/v1"):
        for path in sorted((root / "schemas" / sub).glob("*.json")):
            m[f"schemas/{sub}/{path.name}"] = f"esquemas/{sub}/{path.name}"
    demo = root / "examples/demo"
    for path in sorted(demo.rglob("*")):
        rel = path.relative_to(demo).as_posix()
        if path.is_file() and not rel.startswith("reports/"):
            m[f"examples/demo/{rel}"] = f"demo/{rel}"
    for base in ("src/verificador_mcp", "catalogs"):
        for path in sorted((root / base).rglob("*")):
            rel = path.relative_to(root).as_posix()
            if (path.is_file() and "__pycache__" not in rel and not rel.endswith(".pyc")
                    and rel != "src/verificador_mcp/manifest.py"):
                m[rel] = f"fuente/{rel}"
    for rel in ("docker/Dockerfile", "docker/entrypoint.sh", "requirements.lock"):
        m.setdefault(rel, f"fuente/{rel}")
    m["LICENSE#fuente"] = "fuente/LICENSE"
    m["NOTICE#fuente"] = "fuente/NOTICE"
    return m


def rewrite_links(text: str, source: str, target: str, mapping: dict[str, str]) -> str:
    aliases = {"CONTINUIDAD_LINUX.md": "START.md"}
    out = []
    for line in text.splitlines():
        lost = False

        def repl(match):
            nonlocal lost
            label, link = match.groups()
            if re.match(r"^[a-z][a-z0-9+.-]*:", link, re.I) or link.startswith("#"):
                return match.group(0)
            path, _, frag = link.partition("#")
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
            dest = mapping.get(resolved) or aliases.get(resolved)
            if not dest:
                lost = True
                return label
            rel = posixpath.relpath(dest, posixpath.dirname(target) or ".")
            return f"[{label}]({rel}{'#' + frag if frag else ''})"

        line = LINK.sub(repl, line)
        if lost and line.lstrip().startswith(">"):
            continue
        out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def transform(text: str, source: str, target: str, mapping: dict[str, str]) -> str:
    text = "\n".join(l for l in text.splitlines() if not l.startswith(BANNER)) + "\n"
    for pattern, repl in GUIDES:
        text = pattern.sub(repl, text)
    text = rewrite_links(text, source, target, mapping)
    for old, new in COMMON:
        text = text.replace(old, new)
    if target == "START.md":
        for old, new in START:
            text = text.replace(old, new)
        text = re.sub(r"`(AGENTS|CLAUDE|GEMINI|CHATGPT)\.md`", r"`contexto/\1.md`", text)
    if target.startswith("docs/"):
        # Las líneas que solo tienen sentido en el árbol de mantenimiento no se publican.
        forbidden = POLICY["forbidden_text"] + DEVELOPMENT_ONLY
        text = "\n".join(l for l in text.splitlines() if not any(w in l for w in forbidden)) + "\n"
    return re.sub(r"\n{3,}", "\n\n", text).lstrip("\n")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def listing(folder: Path) -> list[str]:
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())


def write_sums(candidate: Path) -> None:
    rows = [f"{sha256(candidate / rel)}  {rel}" for rel in listing(candidate) if rel != "SHA256SUMS"]
    (candidate / "SHA256SUMS").write_text("\n".join(rows) + "\n", encoding="utf8")


def notices(root: Path, inventory: dict) -> str:
    base = next(l.split()[1] for l in (root / "docker/Dockerfile").read_text().splitlines() if l.startswith("FROM "))
    lines = [f"AVISOS DE TERCEROS · {PRODUCT} {VERSION}", "",
             f"{PRODUCT} · Copyright 2026 {POLICY['copyright']}. Se distribuye bajo la Licencia Apache 2.0 (archivo LICENSE).",
             "Este archivo enumera los componentes de terceros incluidos en image.tar y en fuente/catalogs.",
             "Cada componente conserva su propia licencia. La lista se obtuvo de los metadatos instalados en la imagen distribuida.", "",
             "1. CATÁLOGOS DE ESTÁNDARES (fuente/catalogs/standards y /opt/verificador/verificador_mcp/catalogs/standards)", ""]
    for path in sorted((root / "catalogs/standards").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf8"))
        if not isinstance(data, dict) or "standard" not in data:
            continue
        uris = sorted({s["source_uri"].split("/", 5)[3] + "/" + s["source_uri"].split("/", 5)[4]
                       for s in data.get("sources", []) if s.get("source_uri", "").startswith("https://raw.githubusercontent.com/")})
        origin = f" Origen: https://github.com/{uris[0]}." if uris else ""
        lines.append(f"- {path.name}: {data['standard']} {data['edition']}. Licencia: {data['license']}.{origin}")
    lines += ["",
              "Los catálogos OWASP son extractos de identificadores y títulos publicados por la OWASP Foundation",
              "bajo Creative Commons Attribution-ShareAlike 4.0 International (https://creativecommons.org/licenses/by-sa/4.0/).",
              "Los extractos y sus adaptaciones se comparten bajo la misma licencia. Atribución: OWASP Foundation, https://owasp.org.",
              "Los catálogos ISO son resúmenes elaborados por el proyecto con numerales y títulos de referencia.",
              "No reproducen el texto de las normas ISO/IEC 27001, 27002 ni 27034, cuyos derechos pertenecen a ISO e IEC.",
              "Los textos de la Ley 19.628 y la Ley 21.719 no se incluyen; consúltalos en https://www.bcn.cl/leychile.", "",
              f"2. IMAGEN BASE: {base} (Python {inventory['python']}, Debian). Python: PSF License Agreement.", "",
              "3. PAQUETES PYTHON INSTALADOS EN LA IMAGEN", ""]
    for pkg in inventory["python_packages"]:
        home = f" · {pkg['homepage']}" if pkg.get("homepage") else ""
        lines.append(f"- {pkg['name']} {pkg['version']} · {pkg['license']}{home}")
    lines += ["", "4. PAQUETES DEBIAN INSTALADOS EN LA IMAGEN",
              "El texto completo de cada licencia está en la imagen, en /usr/share/doc/<paquete>/copyright.", ""]
    for pkg in inventory["debian_packages"]:
        lines.append(f"- {pkg['name']} {pkg['version']}")
    return "\n".join(lines) + "\n"


def manifest(candidate: Path, gates: dict) -> dict:
    source = [rel for rel in listing(candidate) if rel.startswith("fuente/")]
    tree = hashlib.sha256("".join(f"{sha256(candidate / r)}  {r}\n" for r in source).encode()).hexdigest()
    return {"product": PRODUCT, "version": VERSION, "platform": POLICY["platform"], "license": POLICY["license"],
            "copyright": POLICY["copyright"],
            "image": {"tag": POLICY["image"], "uid": POLICY["image_uid"], "id": gates.get("image_id"),
                      "archive_sha256": sha256(candidate / "image.tar") if (candidate / "image.tar").exists() else None},
            "profile_defaults": {"remediation_enabled": True, "project_analysis_enabled": True, "expected_tools": 28},
            "source": {"files": len(source), "tree_sha256": tree},
            "validation": gates, "legal_conclusion": "not_determined"}


def assemble(root: Path, out: Path, image_tar: Path | None, inventory: dict, gates: dict) -> Path:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"El directorio de salida no está vacío: {out}")
    out.mkdir(parents=True, exist_ok=True)
    mapping = file_map(root)
    for source, target in mapping.items():
        source_path = root / source.split("#", 1)[0]
        dest = out / target
        dest.parent.mkdir(parents=True, exist_ok=True)
        if target == "START.md":
            body = transform(user_sections(source_path.read_text(encoding="utf8")), source, target, mapping)
            dest.write_text(HEADER.format(version=VERSION) + body, encoding="utf8")
        elif source in POLICY["context_files"]:
            dest.write_text(transform(user_sections(source_path.read_text(encoding="utf8")), source, target, mapping), encoding="utf8")
        elif target.endswith(".md"):
            dest.write_text(transform(source_path.read_text(encoding="utf8"), source, target, mapping), encoding="utf8")
        else:
            shutil.copyfile(source_path, dest)
            if target.endswith(".sh"):
                dest.chmod(0o755)
    (out / "demo/reports").mkdir(parents=True, exist_ok=True)
    (out / "demo/reports/LEEME.txt").write_text("Los informes de la demo se escriben en esta carpeta.\n", encoding="utf8")
    (out / "compose.yml").write_text(COMPOSE.format(version=VERSION), encoding="utf8")
    (out / "config.example.env").write_text(ENV, encoding="utf8")
    (out / "perfil.example.toml").write_text(PROFILE.format(version=VERSION), encoding="utf8")
    (out / "THIRD_PARTY_NOTICES.txt").write_text(notices(root, inventory), encoding="utf8")
    if image_tar is not None:
        shutil.copyfile(image_tar, out / "image.tar")
    seal(out, gates)
    return out


def seal(candidate: Path, gates: dict) -> None:
    (candidate / "release-manifest.json").write_text(
        json.dumps(manifest(candidate, gates), ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf8")
    write_sums(candidate)


def make_zip(candidate: Path, target: Path) -> None:
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for rel in listing(candidate):
            info = zipfile.ZipInfo(f"{FOLDER}/{rel}", date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100755 if rel.endswith(".sh") else 0o100644) << 16
            info.create_system = 3
            with (candidate / rel).open("rb") as src, archive.open(info, "w") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)


def junit_counts(path: Path) -> dict:
    import xml.etree.ElementTree as ET
    total = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for suite in ET.parse(path).getroot().iter("testsuite"):
        for key in total:
            total[key] += int(suite.get(key, 0))
    return total


def gates_summary(args) -> dict:
    junit = junit_counts(args.junit)
    lab = json.loads(args.lab_summary.read_text(encoding="utf8"))
    ok = (junit["failures"] == 0 and junit["errors"] == 0 and junit["tests"] > 0 and lab.get("status") == "passed"
          and lab.get("image_id") == args.image_id and args.docs_status == "consistent")
    return {"status": "passed" if ok else "failed", "image_id": args.image_id,
            "suite": {"artifact": args.junit.parent.name, "junit_sha256": sha256(args.junit), **junit},
            "docs_check": {"artifact": args.docs_artifact, "status": args.docs_status},
            "lab": {"artifact": args.lab_summary.parent.name, "status": lab.get("status"), "image_id": lab.get("image_id"),
                    "runs": len(lab.get("runs", [])), "persistent_reports": args.lab_reports},
            "smoke": None}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="build_release")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("assemble")
    a.add_argument("--root", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--image-tar", type=Path)
    a.add_argument("--inventory", type=Path, required=True)
    a.add_argument("--gates", type=Path, required=True)
    s = sub.add_parser("seal")
    s.add_argument("--candidate", type=Path, required=True)
    s.add_argument("--gates", type=Path, required=True)
    z = sub.add_parser("zip")
    z.add_argument("--candidate", type=Path, required=True)
    z.add_argument("--out", type=Path, required=True)
    g = sub.add_parser("gates")
    g.add_argument("--junit", type=Path, required=True)
    g.add_argument("--lab-summary", type=Path, required=True)
    g.add_argument("--lab-reports", type=int, required=True)
    g.add_argument("--image-id", required=True)
    g.add_argument("--docs-artifact", required=True)
    g.add_argument("--docs-status", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "assemble":
        assemble(args.root, args.out, args.image_tar, json.loads(args.inventory.read_text()), json.loads(args.gates.read_text()))
    elif args.cmd == "seal":
        seal(args.candidate, json.loads(args.gates.read_text()))
    elif args.cmd == "zip":
        make_zip(args.candidate, args.out)
    else:
        summary = gates_summary(args)
        json.dump(summary, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0 if summary["status"] == "passed" else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
