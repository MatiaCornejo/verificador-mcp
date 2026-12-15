"""Perfil de objetivo y confinamiento de rutas (SPEC §6)."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal, Optional

from pydantic import Field, field_validator

from .contracts import Strict

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

Platform = Literal["web", "api", "mobile", "desktop"]
CHECK_IDS = [f"M{i:02d}" for i in range(1, 13)]


class ScopeError(ValueError):
    """Una ruta o recurso queda fuera del ámbito autorizado."""


class ProbeTarget(Strict):
    """Aplicación de pruebas autorizada para las sondas HTTP (SPEC §23): host exacto, métodos y credenciales por variable de entorno."""

    id: str
    base_url: str
    allow_private: bool = False  # permite loopback/red privada (entornos de ensayo aislados); nunca metadatos cloud ni link-local
    allowed_probes: list[str] = Field(default_factory=list)  # vacío = todas las sondas registradas
    credentials_env: dict[str, str] = Field(default_factory=dict)  # sujeto -> VARIABLE_DE_ENTORNO con el token (nunca el token en el perfil)
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    allowed_methods: list[str] = Field(default_factory=lambda: ["GET", "POST", "PUT", "PATCH", "DELETE"])

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        import re

        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", v):
            raise ValueError("id de objetivo no permitido")
        return v


class TargetProfile(Strict):
    target_id: str
    repository_root: Path
    reference_root: Path
    evidence_input_root: Path
    reports_root: Path
    environment: str = "unspecified"
    report_scopes: Optional[list[str]] = None
    project_analysis_enabled: bool = False
    remediation_enabled: bool = False
    remediation_versions: dict[str, list[str]] = Field(default_factory=dict)
    require_bound_evidence: bool = False
    tls_permissions: dict[str, list[str]] = Field(default_factory=dict)
    build_permissions: dict[str, list[str]] = Field(default_factory=dict)
    restore_permissions: dict[str, list[list[str]]] = Field(default_factory=dict)
    # profile -> target -> probe -> methods, intersection with ProbeTarget
    http_permissions: dict[str, dict[str, dict[str, list[str]]]] = Field(default_factory=dict)
    # surface_id -> assertion_id -> rule_id -> source case IDs
    surface_assertions: dict[str, dict[str, dict[str, list[str]]]] = Field(default_factory=dict)
    test_profile_checks: dict[str, list[str]] = Field(default_factory=dict)
    platforms: list[Platform] = Field(default_factory=lambda: ["web", "api"])
    allowed_checks: list[str] = Field(default_factory=lambda: list(CHECK_IDS))
    runners_dir: Optional[Path] = None  # directorio con los procedimientos de prueba fijados por el operador (sonda restore-test)
    scanners_dir: Optional[Path] = None  # directorio con los binarios syft/grype instalados por el operador (sondas sbom-syft y sca-grype)
    active_tests_enabled: bool = False
    test_profile_ids: list[str] = Field(default_factory=list)
    test_targets: list[ProbeTarget] = Field(default_factory=list)  # aplicaciones de prueba para las sondas HTTP
    max_input_bytes: int = 2 * 1024 * 1024
    max_evidence_bytes: int = 10 * 1024 * 1024
    probe_timeout_s: int = 60
    check_timeout_s: int = 300

    @field_validator("test_targets")
    @classmethod
    def _unique_targets(cls, targets):
        if len({t.id for t in targets}) != len(targets):
            raise ValueError("test_targets debe usar identificadores únicos")
        return targets

    @field_validator("allowed_checks")
    @classmethod
    def _known_checks(cls, v: list[str]) -> list[str]:
        bad = [c for c in v if c not in CHECK_IDS]
        if bad:
            raise ValueError(f"checks desconocidos: {bad}")
        return v


def load_profile(path: Path) -> TargetProfile:
    """Carga el TOML; las rutas relativas se resuelven respecto al archivo."""
    path = Path(path).resolve()
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    for key in ("repository_root", "reference_root", "evidence_input_root", "reports_root", "scanners_dir", "runners_dir"):
        if key in raw:
            raw[key] = (path.parent / raw[key]).resolve()
    return TargetProfile(**raw)


def resolve_in_scope(root: Path, relative: str) -> Path:
    """Resuelve `relative` bajo `root`; rechaza escapes y enlaces simbólicos externos."""
    root = Path(root).resolve()
    if Path(relative).is_absolute():
        raise ScopeError(f"ruta absoluta no permitida: {relative}")
    candidate = (root / relative).resolve()  # resolve() sigue symlinks
    try:
        candidate.relative_to(root)
    except ValueError:
        raise ScopeError(f"ruta fuera del ámbito autorizado: {relative}") from None
    return candidate


def read_bounded(path: Path, max_bytes: int) -> bytes:
    """Lee un archivo respetando el límite; el truncamiento se informa como error."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ScopeError(f"{path.name} excede el límite de {max_bytes} bytes ({size})")
    with path.open("rb") as stream:
        data = stream.read(min(size, max_bytes) + 1)
    if len(data) != size:
        raise ScopeError("El archivo cambió durante la lectura")
    return data
