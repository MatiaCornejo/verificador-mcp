"""Manifiestos de dependencias (por nombre de archivo) -> paquetes declarados. Sólo se leen, nunca se instalan."""
from __future__ import annotations

import json
import re
from pathlib import PurePosixPath

import yaml

from .observations import Package
from .registry import register

try:  # Python >= 3.11
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib


def _loc(path: str, text: str, needle: str) -> str:
    i = text.find(needle)
    return f"{path}:{text.count(chr(10), 0, i) + 1}" if i >= 0 else path


class ManifestPack:
    name = "dependency-manifests"
    extensions = (".mod", ".csproj", ".gradle", ".kts")
    filenames = ("package.json", "pubspec.yaml", "pubspec.yml", "requirements.txt", "pyproject.toml", "composer.json", "go.mod", "podfile", "gemfile", "pipfile")
    filename_prefixes = ("requirements",)
    recognizes = (
        "package.json (dependencies, devDependencies, peerDependencies), pubspec.yaml (dependencies, dev_dependencies)",
        "requirements*.txt, pyproject.toml (PEP 621 y Poetry), composer.json (require), go.mod (require)",
        "build.gradle/.kts (implementation/api 'grupo:artefacto'), Podfile (pod), Gemfile (gem), *.csproj (PackageReference)",
    )

    def extract(self, path: str, data: bytes):
        text = data.decode("utf-8", "replace")
        name = PurePosixPath(path).name.lower()
        out: list[Package] = []

        def add(eco: str, pkg: str) -> None:
            if pkg:
                out.append(Package(eco, pkg, _loc(path, text, pkg)))

        if name == "package.json":
            doc = json.loads(text)
            for k in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                for p in (doc.get(k) or {}):
                    add("npm", p)
        elif name in ("pubspec.yaml", "pubspec.yml"):
            doc = yaml.safe_load(text) or {}
            for k in ("dependencies", "dev_dependencies"):
                for p in (doc.get(k) or {}):
                    if p != "flutter":
                        add("pub", p)
        elif name.startswith("requirements") and name.endswith(".txt"):
            for line in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
                if m and not line.lstrip().startswith(("#", "-")):
                    add("pypi", m.group(1).lower().replace("_", "-"))
        elif name == "pyproject.toml":
            doc = tomllib.loads(text)
            for dep in (doc.get("project", {}).get("dependencies") or []):
                m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", dep)
                if m:
                    add("pypi", m.group(1).lower().replace("_", "-"))
            for p in ((doc.get("tool", {}).get("poetry", {}).get("dependencies")) or {}):
                if p.lower() != "python":
                    add("pypi", p.lower().replace("_", "-"))
        elif name == "composer.json":
            doc = json.loads(text)
            for k in ("require", "require-dev"):
                for p in (doc.get(k) or {}):
                    if "/" in p:
                        add("composer", p)
        elif name == "go.mod":
            for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+v[0-9]", text, re.M):
                add("go", m.group(1))
        elif name.endswith((".gradle", ".kts")):
            for m in re.finditer(r"""(?:implementation|api|compileOnly|runtimeOnly|kapt|annotationProcessor)\s*\(?\s*['"]([\w.-]+:[\w.-]+)""", text):
                add("maven", m.group(1))
        elif name == "podfile":
            for m in re.finditer(r"""^\s*pod\s+['"]([^'"]+)""", text, re.M):
                add("cocoapods", m.group(1))
        elif name == "gemfile":
            for m in re.finditer(r"""^\s*gem\s+['"]([^'"]+)""", text, re.M):
                add("rubygems", m.group(1))
        elif name.endswith(".csproj"):
            for m in re.finditer(r"""<PackageReference\s+Include=['"]([^'"]+)""", text):
                add("nuget", m.group(1))
        return out


register(ManifestPack())
