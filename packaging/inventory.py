"""Inventario de componentes de terceros de la imagen runtime.

Se ejecuta DENTRO de la imagen que se va a distribuir (sin red, solo lectura) y escribe JSON en stdout.
No modifica la imagen ni consulta Internet: lee los metadatos instalados (importlib.metadata y dpkg).
"""
import importlib.metadata as metadata
import json
import platform
import subprocess
import sys


def _license(meta) -> str:
    expression = (meta.get("License-Expression") or "").strip()
    if expression:
        return expression
    classifiers = [c.split("::")[-1].strip() for c in (meta.get_all("Classifier") or []) if c.startswith("License ::")]
    if classifiers:
        return "; ".join(sorted(set(classifiers)))
    declared = (meta.get("License") or "").strip()
    if declared:
        first = declared.splitlines()[0].strip()
        return first if len(first) <= 120 else first[:117] + "..."
    return "no declarada en los metadatos"


def _homepage(meta) -> str:
    for entry in meta.get_all("Project-URL") or []:
        label, _, url = entry.partition(",")
        if label.strip().lower() in ("homepage", "home", "source", "repository", "source code"):
            return url.strip()
    return (meta.get("Home-page") or "").strip()


def python_packages() -> list[dict]:
    seen = {}
    for dist in metadata.distributions():
        meta = dist.metadata
        name = (meta.get("Name") or "").strip()
        if not name:
            continue
        seen[name.lower()] = {"name": name, "version": dist.version, "license": _license(meta), "homepage": _homepage(meta)}
    return [seen[key] for key in sorted(seen)]


def debian_packages() -> list[dict]:
    out = subprocess.run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in sorted(out.splitlines()):
        name, _, version = line.partition("\t")
        rows.append({"name": name, "version": version, "copyright": f"/usr/share/doc/{name}/copyright"})
    return rows


def main() -> int:
    json.dump({"python": platform.python_version(), "machine": platform.machine(),
               "python_packages": python_packages(), "debian_packages": debian_packages()},
              sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
