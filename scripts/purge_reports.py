"""Purga de reportes antiguos (`reports_root/<uuid>/`). Solo bajo orden explícita del operador: nunca se ejecuta sola.

Por defecto es un ensayo (lista lo que borraría). Borra únicamente directorios con nombre UUID que contienen `result.json`,
dentro de `--reports-root`, con antigüedad mayor a `--older-than-days`. No toca nada más.

Uso interno de mantenimiento en Docker.
"""
from __future__ import annotations

import argparse
import shutil
import time
import uuid
from pathlib import Path


def candidates(root: Path, older_than_days: int, now: float | None = None) -> list[Path]:
    now = time.time() if now is None else now
    limit = now - older_than_days * 86400
    out = []
    for d in sorted(root.iterdir()) if root.is_dir() else []:
        try:
            uuid.UUID(d.name)
        except ValueError:
            continue
        r = d / "result.json"
        if d.is_dir() and not d.is_symlink() and r.is_file() and r.stat().st_mtime < limit:
            out.append(d)
    return out


def purge(root: Path, older_than_days: int, execute: bool = False, now: float | None = None) -> list[Path]:
    if older_than_days < 1:
        raise ValueError("--older-than-days debe ser >= 1")
    found = candidates(root.resolve(), older_than_days, now)
    if execute:
        for d in found:
            shutil.rmtree(d)
    return found


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reports-root", required=True, type=Path)
    ap.add_argument("--older-than-days", required=True, type=int)
    ap.add_argument("--execute", action="store_true", help="borra de verdad; sin esto solo lista")
    a = ap.parse_args()
    found = purge(a.reports_root, a.older_than_days, a.execute)
    for d in found:
        print(("borrado " if a.execute else "borraría ") + d.name)
    print(f"{len(found)} reporte(s) {'borrados' if a.execute else 'candidatos (ensayo; use --execute para borrar)'}")


if __name__ == "__main__":
    main()
