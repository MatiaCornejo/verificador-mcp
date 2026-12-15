"""Lectores de código por lenguaje. Ver `registry.py` y `observations.py`."""
from __future__ import annotations

from .observations import CodeModel, Dto, GlobalGuard, LogCall, Package, Route
from .registry import analyze, pack_for, packs

_LOADED = False


def load_all() -> None:
    """Importa los paquetes incluidos (cada uno se registra al importarse)."""
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    from . import dart_pack, go_pack, java_pack, js_pack, kotlin_pack, manifests, php_pack, python_pack  # noqa: F401


__all__ = ["CodeModel", "Dto", "GlobalGuard", "LogCall", "Package", "Route", "analyze", "pack_for", "packs", "load_all"]
