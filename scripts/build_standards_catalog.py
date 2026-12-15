"""Construye `catalogs/standards/` desde las fuentes del proyecto (SPEC §31). Se ejecuta a mano; el verificador nunca descarga nada en ejecución.

Fuente principal: la carpeta `compliance-security/` del repositorio (sin red): ASVS 5.0.0, MASWE 1.0, OWASP Top 10 2025, ISO 27001/27002/27034 (documentos del
proyecto) y los grupos de MASVS. Lo que esa carpeta no trae se toma de la fuente oficial con commit fijado y solo con `--refresh-external`: las declaraciones de
los controles MASVS 2.1.0 y TCASVS 5.0.2 (los catálogos ya generados se conservan si no se pide refrescar). Cada fuente guarda su sha256.

Uso interno de mantenimiento en Docker.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RAW = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"
SOURCES = {
    "masvs": {"standard": "OWASP_MASVS", "edition": "2.1.0", "repo": "OWASP/masvs", "tag": "v2.1.0", "commit": "8e133d09f4140518ed04cc254b18be9ff4990ffc",
              "license": "CC BY-SA 4.0 (OWASP)", "files": [f"controls/MASVS-{g}-{n}.md" for g, k in (("STORAGE", 2), ("CRYPTO", 2), ("AUTH", 3), ("NETWORK", 2), ("PLATFORM", 3), ("CODE", 4), ("RESILIENCE", 4), ("PRIVACY", 4)) for n in range(1, k + 1)]},
    "tcasvs": {"standard": "OWASP_TCASVS", "edition": "5.0.2", "repo": "OWASP/TCASVS", "tag": "v5.0.2", "commit": None,
               "license": "CC BY-SA 4.0 (OWASP)", "files": [f"5.0/en/{n}.md" for n in ("0x10-V1-Architecture-and-Threat-Modeling", "0x11-V2-Build-Deployment-and-Environment-Hardening", "0x12-V3-Data-Storage-and-Protection",
                                                                                   "0x13-V4-Code-Quality-and-Exploit-Mitigation", "0x14-V5-Cryptography", "0x15-V6-Network-Communication")]},
}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:  # https con verificación de certificado (predeterminado)
        return r.read()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def commit_of(repo: str, tag: str) -> str:
    return json.loads(fetch(f"https://api.github.com/repos/{repo}/commits/{tag}"))["sha"]


def build_masvs(src: dict, files: dict) -> list[dict]:
    out = []
    for path, (raw, _) in files.items():
        text = raw.decode("utf-8")
        cid = re.match(r"# (MASVS-([A-Z]+)-\d+)", text)
        stmt = re.search(r"## Control\s+(.+?)\s+## ", text, re.S)
        out.append({"id": cid.group(1), "group": cid.group(2), "statement": " ".join(stmt.group(1).split()), "source_locator": path})
    return sorted(out, key=lambda e: (e["group"], int(e["id"].rsplit("-", 1)[1])))


def build_tcasvs(src: dict, files: dict) -> list[dict]:
    out = []
    for path, (raw, _) in files.items():
        chapter = re.match(r"# (V\d+) (.+)", raw.decode("utf-8")).groups()
        section = None
        for line in raw.decode("utf-8").splitlines():
            m = re.match(r"## (V\d+\.\d+) (.+)", line)
            if m:
                section = m.groups()
            row = re.match(r"\|\s*(V\d+\.\d+\.\d+)\s*\|\s*(.+?)\s*\|\s*(\d)\s*\|\s*(.+?)\s*\|", line)
            if row:
                out.append({"id": row.group(1), "chapter_id": chapter[0], "chapter": chapter[1], "section_id": section[0] if section else None, "section": section[1] if section else None,
                            "level": int(row.group(3)), "description": row.group(2), "origin": row.group(4), "source_locator": path})
    return out


EXTERNAL_BUILDERS = {"masvs": build_masvs, "tcasvs": build_tcasvs}



# ------------------------------------------------------------------ fuentes locales (compliance-security/)
def local_file(src: Path, rel: str) -> tuple[str, bytes]:
    p = src / rel
    return rel, p.read_bytes()


def doc(standard: str, edition: str, license_: str, files: dict, entries: list[dict], origin: str, **extra) -> dict:
    ids = [e["id"] for e in entries]
    assert ids and len(ids) == len(set(ids)), f"{standard}: IDs vacíos o repetidos"
    return {"standard": standard, "edition": edition, "origin": origin, "license": license_, **extra,
            "sources": [{"path": p, "sha256": sha(b)} for p, b in sorted(files.items())], "count": len(entries), "entries": entries}


def local_asvs(src: Path) -> dict:
    files, entries = {}, []
    header = (src / "ASVS 5.0/en/0x00-Header.yaml").read_text(encoding="utf-8")
    edition = re.search(r'subtitle:\s*"Version ([0-9.]+)"', header).group(1)
    files["ASVS 5.0/en/0x00-Header.yaml"] = header.encode()
    for f in sorted((src / "ASVS 5.0/en").glob("0x[12]*-V*.md")):
        rel = f"ASVS 5.0/en/{f.name}"
        raw = f.read_bytes()
        files[rel] = raw
        chapter = section = None
        for line in raw.decode("utf-8").splitlines():
            m = re.match(r"# (V\d+) (.+)", line)
            if m:
                chapter = m.groups()
            m = re.match(r"## (V\d+\.\d+) (.+)", line)
            if m:
                section = m.groups()
            row = re.match(r"\|\s*\*\*(\d+\.\d+\.\d+)\*\*\s*\|\s*(.+?)\s*\|\s*(\d)\s*\|", line)
            if row:
                entries.append({"id": f"v{edition}-{row.group(1)}", "short_id": f"V{row.group(1)}", "chapter_id": chapter[0], "chapter": chapter[1],
                                "section_id": section[0] if section else None, "section": section[1] if section else None,
                                "level": int(row.group(3)), "description": row.group(2), "source_locator": rel})
    return doc("OWASP_ASVS", edition, "CC BY-SA 4.0 (OWASP)", files, entries, "compliance-security")


def local_maswe(src: Path) -> dict:
    import yaml

    files, entries = {}, []
    for f in sorted((src / "MASWE 1.0").rglob("MASWE-*.md")):
        rel = str(f.relative_to(src))
        raw = f.read_bytes()
        files[rel] = raw
        fm = yaml.safe_load(raw.decode("utf-8").split("---")[1])
        entries.append({"id": fm["id"], "title": fm["title"], "platform": fm.get("platform", []), "masvs_v2": (fm.get("mappings") or {}).get("masvs-v2", []), "source_locator": rel})
    return doc("OWASP_MASWE", "1.0", "CC BY-SA 4.0 (OWASP)", files, entries, "compliance-security")


def local_top10(src: Path) -> dict:
    files, entries = {}, []
    for f in sorted((src / "OWASP TOP 10 2025/en").glob("A[0-9][0-9]_2025-*.md")):
        rel = str(f.relative_to(src))
        files[rel] = f.read_bytes()
        m = re.match(r"(A\d\d)_2025-(.+)\.md", f.name)
        entries.append({"id": f"{m.group(1)}:2025", "title": m.group(2).replace("_", " "), "source_locator": rel})
    return doc("OWASP_TOP10", "2025", "CC BY-SA 4.0 (OWASP)", files, entries, "compliance-security")


def local_iso(src: Path, name: str, standard: str, edition: str) -> dict:
    rel = f"ISO/{name}.md"
    raw = (src / rel).read_bytes()
    entries, seen = [], set()
    for line in raw.decode("utf-8").splitlines():
        m = re.match(r"(\d+(?:\.\d+)+)\s+(\S.*)", line)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            entries.append({"id": m.group(1), "title": m.group(2).strip(), "source_locator": rel})
    return doc(standard, edition, "Documento del proyecto (resumen; no es el texto de la norma ISO)", {rel: raw}, entries, "compliance-security",
               note="Solo los numerales que los documentos del proyecto desarrollan; un numeral ausente aquí no significa que no exista en la norma.")


def local_masvs_groups(src: Path) -> dict:
    out = {}
    for f in sorted((src / "MASVS 2.0").glob("[0-9][0-9]-MASVS-*.md")):
        m = re.match(r"# (MASVS-[A-Z]+): (.+)", f.read_text(encoding="utf-8").splitlines()[0])
        if m:
            out[m.group(1).split("-", 1)[1]] = {"file": f"MASVS 2.0/{f.name}", "sha256": sha(f.read_bytes()), "title": m.group(2)}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="catalogs/standards")
    ap.add_argument("--src", default="compliance-security")
    ap.add_argument("--refresh-external", action="store_true", help="vuelve a descargar MASVS 2.1.0 y TCASVS 5.0.2 (no están en compliance-security)")
    a = ap.parse_args()
    src, out_dir = Path(a.src), Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    docs = {"asvs-5.0.0.json": local_asvs(src), "maswe-1.0.json": local_maswe(src), "top10-2025.json": local_top10(src),
            "iso27001-2022.json": local_iso(src, "27001", "ISO_27001", "2022"), "iso27002-2022.json": local_iso(src, "27002", "ISO_27002", "2022"),
            "iso27034.json": local_iso(src, "27034", "ISO_27034", "referencia-del-proyecto")}
    # --- fuentes externas (la carpeta del proyecto no las trae)
    for key, build in EXTERNAL_BUILDERS.items():
        s_ = SOURCES[key]
        name = f"{key}-{s_['edition']}.json"
        if a.refresh_external:
            commit = s_["commit"] or commit_of(s_["repo"], s_["tag"])
            files = {}
            for p in s_["files"]:
                url = RAW.format(repo=s_["repo"], commit=commit, path=p)
                files[p] = (fetch(url), url)
            entries = build(s_, files)
            d = {"standard": s_["standard"], "edition": s_["edition"], "origin": "external", "source_repo": f"https://github.com/{s_['repo']}", "tag": s_["tag"], "commit": commit,
                 "license": s_["license"], "sources": [{"path": p, "source_uri": u, "sha256": sha(r)} for p, (r, u) in files.items()], "count": len(entries), "entries": entries}
        else:
            d = json.loads((out_dir / name).read_text(encoding="utf-8"))  # se conserva; falla si no existe
            d.setdefault("origin", "external")
        docs[name] = d
    # --- contraste con lo local: ¿el ID de control MASVS aparece en el mapeo oficial de MASWE de la carpeta?
    maswe_masvs = {m for e in docs["maswe-1.0.json"]["entries"] for m in e["masvs_v2"]}
    groups = local_masvs_groups(src)
    mv = docs["masvs-2.1.0.json"]
    mv["origin_note"] = "Declaraciones de controles: fuente oficial 2.1.0 (commit fijado). compliance-security trae los grupos y el mapeo MASWE→MASVS, no los controles."
    mv["local_groups"] = groups
    for e in mv["entries"]:
        e["in_local_maswe_mapping"] = e["id"] in maswe_masvs
        e["local_group_file"] = (groups.get(e["group"]) or {}).get("file")
    manifest = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "note": "generado por scripts/build_standards_catalog.py; no se descarga nada en ejecución", "catalogs": {}}
    for name, d in sorted(docs.items()):
        text = json.dumps(d, ensure_ascii=False, indent=1) + "\n"
        (out_dir / name).write_text(text, encoding="utf-8")
        manifest["catalogs"][name] = {"standard": d["standard"], "edition": d["edition"], "origin": d.get("origin", "external"), "count": d["count"], "sha256": sha(text.encode("utf-8"))}
        print(name, d["count"], d.get("origin", "external"))
    (out_dir / "MANIFEST.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
