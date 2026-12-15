"""Contexto local por ocurrencia. Nunca se importa ni ejecuta el proyecto."""
from __future__ import annotations

import ast
from yaml import YAMLError
import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Literal, Optional

from pydantic import Field

from ..contracts import Strict
from ..readers.code.manifests import ManifestPack, tomllib
from ..redaction import redact

LANGUAGES = {
    ".py":"python", ".php":"php", ".java":"java", ".kt":"kotlin", ".kts":"kotlin",
    ".js":"javascript", ".mjs":"javascript", ".cjs":"javascript", ".jsx":"javascript",
    ".ts":"typescript", ".tsx":"typescript", ".go":"go", ".dart":"dart",
    ".cs":"csharp", ".swift":"swift", ".rb":"ruby", ".rs":"rust",
}
# No heredar manifiestos de otra raíz, ni siquiera si la raíz más próxima es ilegible.
BOUNDARIES = {"package.json", "pyproject.toml", "requirements.txt", "composer.json",
              "build.gradle", "build.gradle.kts", "pom.xml", "go.mod", "cargo.toml", "gemfile",
              "pubspec.yaml", "pubspec.yml", "package.swift", "pipfile", "podfile"}
FAMILY = {"python":"pypi","javascript":"npm","typescript":"npm","php":"composer","java":"maven",
          "kotlin":"maven","go":"go","dart":"pub","csharp":"nuget","swift":"cocoapods",
          "ruby":"rubygems","rust":"cargo"}
FRAMEWORKS = {
    "pypi":{"django":"django","fastapi":"fastapi","flask":"flask"},
    "npm":{"@nestjs/common":"nestjs","express":"express","react":"react","next":"nextjs"},
    "composer":{"laravel/framework":"laravel","symfony/framework-bundle":"symfony"},
    "maven":{"org.springframework.boot:spring-boot-starter-web":"spring",
             "org.springframework:spring-web":"spring","io.ktor:ktor-server-core":"ktor"},
    "go":{"github.com/gin-gonic/gin":"gin"}, "rubygems":{"rails":"rails"},
    "pub":{"flutter":"flutter"}, "cargo":{"actix-web":"actix"},
    "nuget":{"microsoft.aspnetcore.mvc":"aspnet"},
}
RUNNERS = {"pypi":{"pytest":"pytest"}, "npm":{"jest":"jest","vitest":"vitest","mocha":"mocha"},
           "composer":{"phpunit/phpunit":"phpunit","pestphp/pest":"pest"},
           "maven":{"org.junit.jupiter:junit-jupiter":"junit","junit:junit":"junit"},
           "pub":{"flutter_test":"flutter_test"},"nuget":{"xunit":"xunit","nunit":"nunit"},
           "rubygems":{"rspec":"rspec"}}


class Technology(Strict):
    level: Literal["L0","L1","L2","L3","L4","L5"] = "L0"
    platform: Optional[str] = None
    language: Optional[str] = None
    component: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = Field(default=None, ge=1)
    symbol: Optional[str] = None
    file_digest: Optional[str] = None
    framework: Optional[str] = None
    framework_version: Optional[str] = None
    version_status: Literal["unknown","declared","approved_pin","not_approved"] = "unknown"
    test_runner: Optional[str] = None
    manifests: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _packages(name, data):
    """Solo se exponen identificadores del registro y versiones numéricas exactas."""
    text = data.decode("utf-8-sig")
    if name in ("package.json","composer.json"):
        doc = json.loads(text)
        eco, groups = (("npm", ("dependencies","devDependencies","peerDependencies")) if name == "package.json"
                       else ("composer", ("require","require-dev")))
        for group in groups:
            for package, spec in doc.get(group, {}).items():
                yield eco, package, spec, group == groups[0]
    elif name == "pyproject.toml" or name.startswith("requirements"):
        if name == "pyproject.toml":
            doc = tomllib.loads(text)
            project = doc.get("project", {})
            deps = list(project.get("dependencies", []))
            poetry = doc.get("tool", {}).get("poetry", {})
            for package, spec in poetry.get("dependencies", {}).items():
                yield "pypi", package.lower(), spec, True
            for group in project.get("optional-dependencies", {}).values():
                if any(re.match(r"^pytest\b(?!-)", dep, re.I) for dep in group):
                    yield "pypi", "pytest", None, False
            if "pytest" in doc.get("tool", {}):
                yield "pypi", "pytest", None, False
        else:
            deps = text.splitlines()
        for dep in deps:
            m = re.match(r"^\s*([\w.-]+)(?:\[[^\]]+\])?\s*(.*)$", dep)
            if m:
                spec = m[2].split("#")[0].strip()
                yield "pypi", m[1].lower(), spec[2:].strip() if spec.startswith("==") else None, True
    elif name == "cargo.toml":
        for package, spec in tomllib.loads(text).get("dependencies", {}).items():
            yield "cargo", package, spec[1:] if isinstance(spec,str) and spec.startswith("=") else None, True
    elif name == "pom.xml":
        from xml.etree import ElementTree as ET
        if "<!" in text:
            raise ValueError("XML no admitido")
        root = ET.fromstring(text)
        for dep in root.findall("./{*}dependencies/{*}dependency"):
            package = dep.findtext("{*}groupId","") + ":" + dep.findtext("{*}artifactId","")
            yield "maven", package, dep.findtext("{*}version"), dep.findtext("{*}scope") != "test"
    else:
        if name in ("pubspec.yaml", "pubspec.yml"):
            import yaml
            doc = yaml.safe_load(text) or {}
            for group in ("dependencies", "dev_dependencies"):
                for package in (doc.get(group) or {}).keys():
                    yield "pub", package, None, group == "dependencies"
            return
        for pkg in ManifestPack().extract(name, data):
            yield pkg.ecosystem, pkg.name.lower(), None, True


def _python(text):
    try:
        tree = ast.parse(text)
    except (ValueError, SyntaxError, RecursionError):
        return [], set()
    parents, imports = [], set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if len(node.name) <= 100 and redact(node.name) == node.name:
                parents.append((node.lineno, node.end_lineno, node.name))
        elif isinstance(node, ast.Import):
            imports.update(item.name.split(".")[0] for item in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            imports.add(node.module.split(".")[0])
    return sorted(parents), imports


def _component(root, path, budget, cache):
    for folder in PurePosixPath(path).parents:
        if folder not in cache:
            base = root / folder
            names = []
            for p in base.iterdir():
                n = p.name.lower()
                if n in BOUNDARIES or n.endswith(".csproj") or (n.startswith("requirements") and n.endswith(".txt")):
                    names.append(p)
                    if len(names) > 16:
                        raise ValueError("Demasiados manifiestos")
            cache[folder] = sorted(names)
        if cache[folder]:
            rows, names = [], []
            for p in cache[folder]:
                if p not in budget["parsed"]:
                    if p.is_symlink() or not p.is_file() or p.resolve() != p:
                        raise ValueError("Manifiesto no regular")
                    size = p.stat().st_size
                    if size > min(524288, budget["remaining"]):
                        raise ValueError("Límite de lectura")
                    with p.open("rb") as stream:
                        data = stream.read(size + 1)
                    if len(data) != size:
                        raise ValueError("Manifiesto inestable")
                    budget["remaining"] -= size
                    budget["parsed"][p] = list(_packages(p.name.lower(), data))
                rows.extend(budget["parsed"][p])
                rel = p.relative_to(root).as_posix()
                if redact(rel) != rel or not re.fullmatch(r"[\w./@+ -]+", rel):
                    raise ValueError("Ruta no publicable")
                names.append(rel)
            return str(folder), names, rows
    return None, [], []


def _resolve(path, line, data, ctx, budget, cache):
    lang = LANGUAGES.get(PurePosixPath(path).suffix.lower())
    tech = Technology(language=lang, file=path, line=line, file_digest=_sha(data), level="L2" if lang else "L0")
    if not lang:
        return tech
    imports = set()
    if lang == "python" and len(data) <= 512000:
        if path not in budget["ast"]:
            budget["ast"][path] = _python(data.decode("utf-8","replace"))
        spans, imports = budget["ast"][path]
        symbol = ".".join(name for start, end, name in spans if start <= line <= end)
        tech.symbol = symbol if symbol and len(symbol) <= 240 else None
    if any(part in (".", "..") for part in PurePosixPath(path).parts):
        return tech
    try:
        root = ctx.profile.repository_root.resolve()
        if (root / path).resolve() != root / path:
            return Technology(warnings=["UNBOUND_LINK"])
        folder, manifests, rows = _component(ctx.profile.repository_root.resolve(), path, budget, cache)
    except (YAMLError, OSError, ValueError, AttributeError, TypeError, RecursionError, SyntaxError, KeyError):
        tech.warnings.append("MANIFEST_UNAVAILABLE")
        return tech
    if folder is None:
        tech.warnings.append("NO_COMPONENT_MANIFEST")
        return tech
    tech.component, tech.manifests = folder, manifests
    frameworks, runners = {}, set()
    for eco, pkg, spec, runtime in rows:
        if FAMILY[lang] != eco:
            continue
        fw = FRAMEWORKS.get(eco, {}).get(pkg)
        runner = RUNNERS.get(eco, {}).get(pkg)
        if runner:
            runners.add(runner)
        if fw and runtime:
            exact = spec if isinstance(spec, str) and re.fullmatch(r"\d{1,6}\.\d{1,6}\.\d{1,6}", spec) else None
            frameworks.setdefault(fw, set()).add(exact)
    if len(runners) == 1:
        tech.test_runner = next(iter(runners))
    elif runners:
        tech.warnings.append("AMBIGUOUS_TEST_RUNNER")
    if len(frameworks) > 1:
        tech.warnings.append("AMBIGUOUS_FRAMEWORK")
        return tech
    if frameworks:
        fw, versions = next(iter(frameworks.items()))
        tech.framework = fw
        tech.level = "L3"
        tech.warnings.append("DECLARATION_NOT_RUNTIME")
        if len(versions) == 1 and None not in versions:
            tech.framework_version = next(iter(versions))
            tech.version_status = "declared"
            policy = ctx.profile.remediation_versions.get(fw)
            if policy is not None:
                if tech.framework_version in policy:
                    tech.version_status = "approved_pin"
                    tech.level = "L5" if tech.symbol and fw in imports else "L4"
                else:
                    tech.version_status = "not_approved"
                    tech.level = "L2"
                    tech.warnings.append("VERSION_NOT_APPROVED")
        else:
            tech.warnings.append("VERSION_UNRESOLVED")
            if fw in ctx.profile.remediation_versions:
                tech.level = "L2"
                tech.version_status = "not_approved"
    return tech



def capture(ctx, cases):
    """Resolver solo localizadores únicos respaldados por bytes realmente inspeccionados."""
    sources = {k[5:]: data for k, data in ctx.digest_parts if k.startswith("repo:")}
    cache, locations, result = {}, {}, {}
    budget = {"remaining": 4*1024*1024, "parsed": {}, "ast": {}}
    for case in cases:
        if case.origin.value != "static_inspection" or case.status.value not in ("failed","review_required"):
            continue
        candidates = set()
        for eid in case.evidence_ids:
            path, sep, num = eid.rpartition(":")
            if (sep and num.isascii() and num.isdecimal() and len(num) <= 8 and path in sources
                    and len(path) <= 400 and redact(path) == path and re.fullmatch(r"[\w./@+ -]+",path)
                    and ".." not in PurePosixPath(path).parts and not path.startswith("/")):
                candidates.add((path, int(num)))
        if len(candidates) != 1:
            continue
        path, line = next(iter(candidates))
        if (path, line) not in locations:
            if len(locations) >= 1000 or not 1 <= line <= sources[path].count(b"\n")+1:
                continue
            tech = _resolve(path, line, sources[path], ctx, budget, cache)
            locations[path, line] = tech.model_dump()
        result[case.case_id] = locations[path, line]
    return result


def from_report(context, case, blocked=False):
    if blocked:
        return Technology(warnings=["UNVERIFIED_CONTEXT"])
    data = context.get("technology_by_case", {}).get(case.case_id)
    if data:
        return Technology.model_validate(data).model_copy(update={"platform":case.surface})
    return Technology(level="L1" if case.surface else "L0", platform=case.surface,
                      warnings=["NO_BOUND_SOURCE"])

