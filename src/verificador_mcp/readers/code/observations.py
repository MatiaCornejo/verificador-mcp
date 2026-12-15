"""Observaciones normalizadas que producen los paquetes de patrones por lenguaje.

Las reglas de los checks consumen este contrato y no saben de lenguajes ni frameworks. Todo lo observado es
un indicio con localizador: encontrar un marcador de autenticación no prueba autorización efectiva."""
from __future__ import annotations

from dataclasses import dataclass, field


TEST_SEGMENTS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "fixtures", "__mocks__", "mocks", "testing", "integration_test", "test_driver"}


def is_test_path(locator: str) -> bool:
    """Los hallazgos de archivos de prueba (fixtures, mocks) se excluyen del análisis de código de producción."""
    parts = [p.lower() for p in locator.split(":")[0].replace("\\", "/").split("/")]
    name = parts[-1] if parts else ""
    return bool(set(parts[:-1]) & TEST_SEGMENTS) or name.startswith("test_") or name.endswith(("_test.py", "_test.dart", "_test.go", "test.php", "test.java", "tests.java", "test.kt", "tests.kt", ".test.ts", ".test.js", ".spec.ts", ".spec.js", "_test.go", "test.php"))


@dataclass(frozen=True)
class Dto:
    model: str       # clase/tipo que agrupa los campos
    field: str
    type: str
    locator: str     # archivo:línea
    framework: str   # p. ej. pydantic, dataclass, typescript-interface, dart-class


@dataclass(frozen=True)
class Route:
    method: str      # GET, POST… (o ANY)
    path: str
    markers: tuple[str, ...]   # decoradores/dependencias/middleware asociados a la ruta
    locator: str
    framework: str


@dataclass(frozen=True)
class GlobalGuard:
    marker: str      # middleware/guard aplicado a todo el archivo o aplicación
    locator: str
    framework: str


@dataclass(frozen=True)
class LogCall:
    callee: str                  # logger.info, console.log, print…
    names: tuple[str, ...]       # identificadores y claves referidas en los argumentos
    whole_objects: tuple[str, ...]   # variables pasadas enteras (p. ej. el registro completo)
    locator: str
    lang: str


@dataclass(frozen=True)
class Package:
    ecosystem: str   # pypi, npm, pub, composer, go, maven, cocoapods, rubygems, nuget
    name: str
    locator: str


@dataclass
class CodeModel:
    dtos: list[Dto] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    guards: list[GlobalGuard] = field(default_factory=list)
    logs: list[LogCall] = field(default_factory=list)
    packages: list[Package] = field(default_factory=list)
    files: dict[str, int] = field(default_factory=dict)          # paquete -> archivos analizados
    unparsed: list[str] = field(default_factory=list)             # archivos reconocidos que no se pudieron analizar
    unrecognized: dict[str, int] = field(default_factory=dict)    # extensión de código sin paquete de patrones -> archivos
    recognizes: dict[str, tuple[str, ...]] = field(default_factory=dict)  # paquete -> patrones que reconoce
