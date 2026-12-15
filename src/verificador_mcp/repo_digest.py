"""Digest del árbol examinado (SPEC §6: fijar revisión/digest autorizados y compararlos).

`artifact_revision` lo declara el operador; este digest es lo que realmente había en el snapshot.
No sigue enlaces simbólicos ni sale del ámbito. Los archivos se leen por bloques.
"""
from __future__ import annotations

import hashlib
from .runtime import remaining as check_deadline
import os
from pathlib import Path
from typing import Iterable

MAX_BYTES = 2 * 1024**3  # tope de bytes leídos por cálculo; si se supera, el digest se declara parcial


def _listing(root: Path, skip_dirs: Iterable[str]) -> tuple[list[tuple[str, int, int]], bool]:
    out = []
    errors = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=errors.append):
        check_deadline()
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (Path(dirpath)/d).is_symlink()
                            and not getattr(Path(dirpath)/d,"is_junction",lambda: False)())
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink():
                continue
            try:
                st = p.stat()
            except OSError as exc:
                errors.append(exc)
                continue
            out.append((p.relative_to(root).as_posix(), st.st_size, st.st_mtime_ns))
    return out, bool(errors)


def tree_digest(root: Path, skip_dirs: Iterable[str], max_bytes: int = MAX_BYTES) -> dict:
    root = Path(root).resolve()
    if not root.is_dir():
        return {"sha256": None, "files": 0, "bytes": 0, "partial": False, "exists": False}
    listing, partial = _listing(root, skip_dirs)
    h = hashlib.sha256()
    total = files = 0
    for rel, size, mtime in listing:
        if total + size > max_bytes:
            partial = True
            continue
        fh = hashlib.sha256()
        try:
            with open(root / rel, "rb") as f:
                remaining = size
                while remaining:
                    check_deadline()
                    chunk = f.read(min(remaining, 1 << 20))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    fh.update(chunk)
                stat = os.fstat(f.fileno())
                if remaining or stat.st_size != size or stat.st_mtime_ns != mtime:
                    partial = True
                    continue
        except OSError:
            partial = True
            continue
        h.update(rel.encode("utf-8") + b"\0" + fh.digest())
        total += size
        files += 1
    result = {"sha256": h.hexdigest(), "files": files, "bytes": total, "partial": partial, "exists": True}
    return result
