"""Registro de paquetes de patrones: añadir un lenguaje es añadir un archivo; ningún check cambia."""
from __future__ import annotations

from pathlib import PurePosixPath
from typing import Iterable, Optional, Protocol

from .observations import CodeModel, Dto, GlobalGuard, LogCall, Package, Route

# Extensiones de código frecuentes sin paquete: se declaran como límite en vez de ignorarse en silencio.
KNOWN_CODE_EXTS = {".kts", ".swift", ".cs", ".rb", ".rs", ".scala", ".c", ".cpp", ".cc", ".m", ".mm", ".ex", ".exs", ".lua", ".pl"}


class LanguagePack(Protocol):
    name: str
    extensions: tuple[str, ...]      # extensiones que analiza (minúsculas, con punto)
    filenames: tuple[str, ...]       # nombres exactos (manifiestos)
    recognizes: tuple[str, ...]      # patrones que reconoce, para list_validation_capabilities

    def extract(self, path: str, data: bytes) -> list: ...


_PACKS: list[LanguagePack] = []


def register(pack: LanguagePack) -> LanguagePack:
    _PACKS.append(pack)
    return pack


def packs() -> list[LanguagePack]:
    from . import load_all  # noqa: F401  (registra los paquetes incluidos)

    load_all()
    return list(_PACKS)


def pack_for(path: str) -> Optional[LanguagePack]:
    p = PurePosixPath(path)
    name, ext = p.name.lower(), p.suffix.lower()
    for pack in packs():
        if name in pack.filenames or (ext in pack.extensions and ext):
            return pack
        if any(name.startswith(f) for f in getattr(pack, "filename_prefixes", ())):
            return pack
    return None


def analyze(files: Iterable[tuple[str, bytes]]) -> CodeModel:
    model = CodeModel()
    for pack in packs():
        model.recognizes[pack.name] = tuple(pack.recognizes)
    for rel, data in files:
        pack = pack_for(rel)
        if pack is None:
            ext = PurePosixPath(rel).suffix.lower()
            if ext in KNOWN_CODE_EXTS:
                model.unrecognized[ext] = model.unrecognized.get(ext, 0) + 1
            continue
        try:
            obs = pack.extract(rel, data)
        except Exception:  # un archivo hostil o roto no tumba el análisis: se declara
            model.unparsed.append(rel)
            continue
        if obs is None:
            model.unparsed.append(rel)
            continue
        model.files[pack.name] = model.files.get(pack.name, 0) + 1
        for o in obs:
            if isinstance(o, Dto):
                model.dtos.append(o)
            elif isinstance(o, Route):
                model.routes.append(o)
            elif isinstance(o, GlobalGuard):
                model.guards.append(o)
            elif isinstance(o, LogCall):
                model.logs.append(o)
            elif isinstance(o, Package):
                model.packages.append(o)
    return model
