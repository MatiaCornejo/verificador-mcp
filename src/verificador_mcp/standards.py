"""Catálogo local de referencias normativas (ASVS 5.0.0, MASVS 2.1.0, TCASVS 5.0.2).

Se distribuye en `catalogs/standards/`. En
ejecución solo se lee. Se verifica el sha256 de cada archivo contra `MANIFEST.json`. Las entradas ISO proceden de documentos locales del proyecto.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Optional

_bundled = Path(__file__).resolve().parent / "catalogs"
DEFAULT_DIR = (_bundled if _bundled.is_dir() else Path(__file__).resolve().parents[2] / "catalogs") / "standards"
ALIASES = {"ASVS": "OWASP_ASVS", "MASVS": "OWASP_MASVS", "TCASVS": "OWASP_TCASVS", "MASWE": "OWASP_MASWE", "TOP10": "OWASP_TOP10",
           "ISO27001": "ISO_27001", "ISO27001:2022": "ISO_27001", "ISO27001:2022:AnnexA": "ISO_27001", "ISO27002": "ISO_27002", "ISO27002:2022": "ISO_27002", "ISO27034": "ISO_27034"}
GROUP_KEYS = {"OWASP_ASVS": "chapter_id", "OWASP_TCASVS": "chapter_id", "OWASP_MASVS": "group"}


def standards_dir() -> Path:
    env = os.environ.get("VERIFICADOR_CATALOG")
    return (Path(env).parent / "standards") if env else DEFAULT_DIR


def canonical(standard: str) -> str:
    s = standard.strip()
    return ALIASES.get(s, s)


@lru_cache(maxsize=4)
def _load(directory: str) -> dict:
    d = Path(directory)
    manifest = json.loads((d / "MANIFEST.json").read_text(encoding="utf-8"))
    out: dict[str, dict] = {"_problems": [], "_map": {}}
    for name, meta in manifest["catalogs"].items():
        raw = (d / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != meta["sha256"]:
            out["_problems"].append(f"{name}: sha256 distinto del MANIFEST; catálogo local alterado")
            continue
        doc = json.loads(raw)
        key = f"{doc['standard']}:{doc['edition']}"
        out[key] = {"meta": {**{k: doc[k] for k in ("standard", "edition", "license", "count")}, **{k: doc.get(k) for k in ("origin", "tag", "commit")}}, "entries": {e["id"]: e for e in doc["entries"]}}
    pm = d / "project_map.json"
    if pm.is_file():
        out["_map"] = json.loads(pm.read_text(encoding="utf-8"))
    return out


def load() -> dict:
    try:
        return _load(str(standards_dir()))
    except (OSError, ValueError, KeyError):
        return {"_problems": ["catálogo local de referencias normativas no disponible"], "_map": {}}


def editions() -> dict[str, dict]:
    return {k: v["meta"] for k, v in load().items() if not k.startswith("_")}


def known_identifiers() -> dict[str, set[str]]:
    return {k: set(v["entries"]) for k, v in load().items() if not k.startswith("_")}


def lookup(standard: str, edition: str, identifier: str) -> Optional[dict]:
    src = load().get(f"{canonical(standard)}:{edition}")
    return src["entries"].get(identifier) if src else None


def chapters(standard: str, edition: str) -> set[str]:
    """Capítulos o grupos reales de la edición (p. ej. V8, MASVS-AUTH → AUTH)."""
    src = load().get(f"{canonical(standard)}:{edition}")
    if not src:
        return set()
    key = GROUP_KEYS.get(canonical(standard))
    if not key:
        return set()
    return {str(e[key]) for e in src["entries"].values() if e.get(key)}


def refs_for_rule(rule_id: str) -> list[str]:
    """`standard_refs` de un hallazgo: identificadores oficiales verificados en el catálogo local (la correspondencia es propuesta)."""
    out = []
    for ref in load().get("_map", {}).get("rules", {}).get(rule_id, []):
        std, ed, ident = ref.split(":", 2)
        if lookup(std, ed, ident):
            out.append(f"{std}@{ed}:{ident}")
    return out


def exact_reference_states(references: list[dict]) -> list[dict]:
    """`selected_exact_project_references` del catálogo con su estado real: `official_identifier_checked` si existe en la fuente local."""
    out = []
    for r in references:
        e = lookup(r["standard"], r["edition"], r["identifier"])
        out.append({**r, "validation_state": "official_identifier_checked" if e else r.get("validation_state", "project_reference_to_cotejar"),
                    "level": e.get("level") if e else None, "official_text": (e.get("description") or e.get("statement")) if e else None})
    return out


def normativa() -> dict:
    """Versión y hashes de la ley usada como referencia (`catalogs/normativa.json`); se registra en `context.json`."""
    p = standards_dir().parent / "normativa.json"
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return {"law": d["law"], "version": d["version"], "in_force_from": d["in_force_from"], "files": d["files"], "project_sources": d.get("project_sources", {})}
    except (OSError, ValueError, KeyError):
        return {"law": None, "version": None, "note": "catalogs/normativa.json no disponible"}


_PREFIXES = {"ASVS5": ("OWASP_ASVS", "5.0.0"), "MASVS2.1": ("OWASP_MASVS", "2.1.0"), "TCASVS5.0.2": ("OWASP_TCASVS", "5.0.2")}


def check_surface_references(platform_profiles: list[dict]) -> dict:
    """Comprueba que cada capítulo, grupo o requisito citado en `project_standard_reference` de las superficies exista en la fuente oficial local.

    Formatos del catálogo: `ASVS5:V4,V8`, `ASVS5:8.2.2`, `MASVS2.1:STORAGE,PRIVACY-1`, `TCASVS5.0.2:V3`. Una referencia de capítulo no es un requisito probado.
    """
    checked, unresolved = 0, []
    for plat in platform_profiles:
        for s in plat.get("surfaces", []):
            ref = s.get("project_standard_reference", "")
            head, _, body = ref.partition(":")
            if head not in _PREFIXES:
                unresolved.append({"surface_id": s["surface_id"], "reference": ref, "token": head, "reason": "estándar o edición sin fuente local"})
                continue
            std, ed = _PREFIXES[head]
            groups = chapters(std, ed)
            for tok in [t.strip() for t in body.split(",") if t.strip()]:
                checked += 1
                if std == "OWASP_ASVS":
                    ok = tok in groups if tok.startswith("V") and tok[1:].isdigit() else bool(lookup(std, ed, f"v{ed}-{tok}"))
                elif std == "OWASP_TCASVS":
                    ok = tok in groups or bool(lookup(std, ed, tok))
                else:
                    ok = tok in groups or bool(lookup(std, ed, f"MASVS-{tok}"))
                if not ok:
                    unresolved.append({"surface_id": s["surface_id"], "reference": ref, "token": tok, "reason": "no existe en la fuente local"})
    return {"checked": checked, "unresolved": unresolved}


def _expand_iso(text: str) -> list[str]:
    """`5.8, 5.9, 8.25 a 8.29, 5.15 a 5.18` → numerales; los rangos solo se expanden dentro del mismo capítulo (`8.25 a 8.29`)."""
    ids, toks = [], re.findall(r"\b(\d+\.\d+)\b(?:\s+a\s+(\d+\.\d+)\b)?", text)
    for a, b in toks:
        ids.append(a)
        if b:
            (pa, na), (pb, nb) = a.split("."), b.split(".")
            if pa == pb and int(nb) > int(na):
                ids += [f"{pa}.{n}" for n in range(int(na) + 1, int(nb) + 1)]
            else:
                ids.append(b)
    return ids


def check_family_references(families: list[dict]) -> dict:
    """Comprueba las referencias en texto de las familias de trazabilidad (ISO 27002, capítulos ASVS/TCASVS, grupos y controles MASVS) contra las fuentes locales.

    `unresolved` no es un error de la familia: indica que la fuente local del proyecto no desarrolla ese numeral (p. ej. ISO, cuyos documentos son resúmenes).
    """
    out: dict[str, dict] = {k: {"checked": 0, "unresolved": []} for k in ("ISO_27002:2022", "OWASP_ASVS:5.0.0", "OWASP_MASVS:2.1.0", "OWASP_TCASVS:5.0.2")}

    def mark(key: str, family: str, token: str, ok: bool) -> None:
        out[key]["checked"] += 1
        if not ok:
            out[key]["unresolved"].append({"mapping_id": family, "token": token})

    for f in families:
        fid = f["mapping_id"]
        for n in _expand_iso(f.get("iso_project_references", "")):
            mark("ISO_27002:2022", fid, n, bool(lookup("ISO_27002", "2022", n)))
        asvs = f.get("asvs_project_references", "")
        for ch in re.findall(r"\bV(\d+)\b", asvs):
            mark("OWASP_ASVS:5.0.0", fid, f"V{ch}", f"V{ch}" in chapters("OWASP_ASVS", "5.0.0"))
        for rid in re.findall(r"\b(?:v5\.0\.0-)?(\d+\.\d+\.\d+)\b", asvs):
            mark("OWASP_ASVS:5.0.0", fid, rid, bool(lookup("OWASP_ASVS", "5.0.0", f"v5.0.0-{rid}")))
        mob = f.get("mobile_desktop_project_references", "")
        for g in re.findall(r"MASVS-([A-Z]+)\b(?!-\d)", mob):
            mark("OWASP_MASVS:2.1.0", fid, f"MASVS-{g}", g in chapters("OWASP_MASVS", "2.1.0"))
        for cid in re.findall(r"\b(MASVS-[A-Z]+-\d+)\b", mob):
            mark("OWASP_MASVS:2.1.0", fid, cid, bool(lookup("OWASP_MASVS", "2.1.0", cid)))
        tc = re.search(r"TCASVS\s+(V\d+(?:\s*/\s*V\d+)*|V\d+[^,;]*)", mob)
        if tc:
            for ch in re.findall(r"V\d+", tc.group(0)):
                mark("OWASP_TCASVS:5.0.2", fid, ch, ch in chapters("OWASP_TCASVS", "5.0.2"))
    return out


def problems() -> list[str]:
    return list(load().get("_problems", []))
