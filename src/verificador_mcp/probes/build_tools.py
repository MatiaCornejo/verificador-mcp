"""Sondas de evidencia de build: `sbom-syft` y `sca-grype` (SPEC §23, §30.9; propuesta F10).

Ejecutan un binario instalado por el operador con **comando fijo** (lista de argumentos, sin shell), solo sobre
`repository_root`, solo en `isolated_test`, sin red y con la base de avisos **sin auto-actualización**: la fecha de la
base se registra y el límite de antigüedad lo decide el operador (`M12.max_advisory_age_days`). El repositorio examinado
es un dato no confiable: las herramientas lo leen, nunca se ejecuta su código. Nada se instala ni se envía a terceros.
"""
from __future__ import annotations

import json
import os
import subprocess
from ..runtime import bounded_process
import tempfile
from pathlib import Path
from typing import Optional

MAX_OUTPUT = 50 * 1024 * 1024  # una salida mayor se trata como fallo, no se interpreta parcialmente
SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "negligible", "unknown": "unknown"}


def _env(tmp: str, db_dir: Optional[str]) -> dict:
    env = {
        "PATH": "/usr/bin:/bin", "HOME": tmp, "XDG_CACHE_HOME": tmp, "TMPDIR": tmp,
        "SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_DB_AUTO_UPDATE": "false",     # nunca descarga: la antigüedad se informa, no se arregla en silencio
        "GRYPE_DB_VALIDATE_AGE": "false",    # el límite de antigüedad lo aplica M12 con el umbral del operador
    }
    if db_dir:
        env["GRYPE_DB_CACHE_DIR"] = db_dir
    return env


def _run(argv: list[str], timeout: float, db_dir: Optional[str]) -> tuple[Optional[bytes], Optional[str]]:
    """(stdout, error). `argv` es una lista fija: nunca se pasa por un shell."""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            p = bounded_process(argv, timeout, tmp, _env(tmp, db_dir), MAX_OUTPUT)
        except OverflowError:
            return None, "salida demasiado grande"
        except subprocess.TimeoutExpired:
            return None, f"tiempo de espera agotado ({int(timeout)} s)"
        except OSError as e:
            return None, f"no se pudo ejecutar: {e.__class__.__name__}"
    if p.returncode != 0:
        return None, f"código de salida {p.returncode}: {p.stderr.decode('utf-8', 'replace').strip().splitlines()[-1][:200] if p.stderr.strip() else 'sin mensaje'}"
    if len(p.stdout) > MAX_OUTPUT:
        return None, "salida demasiado grande"
    return p.stdout, None


def find_tool(scanners_dir: Optional[Path], name: str) -> Optional[Path]:
    if not scanners_dir:
        return None
    p = Path(scanners_dir) / (name + ".exe" if os.name == "nt" else name)
    return p if p.is_file() and os.access(p, os.X_OK) else None


def _json(raw: Optional[bytes]) -> Optional[dict]:
    try:
        v = json.loads(raw) if raw else None
        return v if isinstance(v, dict) else None
    except (ValueError, TypeError):
        return None


def parse_syft(cyclonedx: dict, version: dict, *, scope: str, timestamp: str, artifact_digest: Optional[str]) -> dict:
    tools = ((cyclonedx.get("metadata") or {}).get("tools") or {}).get("components") or []
    name = next((t.get("name") for t in tools if t.get("name")), "syft")
    ver = next((t.get("version") for t in tools if t.get("version")), version.get("version"))
    return {"kind": "sbom", "tool": name, "tool_version": ver, "scope": scope, "timestamp": timestamp,
            "artifact_digest": artifact_digest, "components": len(cyclonedx.get("components") or []), "findings": []}


def parse_grype(report: dict, version: dict, db: dict, *, scope: str, timestamp: str, artifact_digest: Optional[str]) -> dict:
    desc = report.get("descriptor") or {}
    findings = []
    for m in report.get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        cves = sorted({x for x in [v.get("id"), *[r.get("id") for r in m.get("relatedVulnerabilities") or []]] if str(x).startswith("CVE-")})
        findings.append({"id": v.get("id"), "cves": cves, "severity": SEV.get(str(v.get("severity", "")).lower(), "unknown"),
                         "package": a.get("name"), "version": a.get("version"), "type": a.get("type")})
    ignore = ((desc.get("configuration") or {}).get("ignore")) or []
    excluded = sum(1 for r in ignore if any(r.get(k) for k in ("vulnerability", "reason", "namespace", "fix-state")) or any((r.get("package") or {}).values()))
    built = db.get("built")
    return {"kind": "sca", "tool": desc.get("name") or "grype", "tool_version": desc.get("version") or version.get("version"), "scope": scope,
            "timestamp": timestamp, "artifact_digest": artifact_digest, "advisory_db_date": built if db.get("valid", True) else None,
            "advisory_db_valid": bool(db.get("valid", False)), "findings": findings,
            "excluded_rules": [f"{excluded} regla(s) de exclusión configuradas en grype (incluidas las predeterminadas)"] if excluded else []}


def run_syft(root: Path, scanners_dir: Optional[Path], *, timeout: float, scope: str, timestamp: str, artifact_digest: Optional[str]) -> dict:
    bin_ = find_tool(scanners_dir, "syft")
    if bin_ is None:
        return {"ok": False, "error_kind": "not_installed", "error": "syft no está instalado en scanners_dir"}
    out, err = _run([str(bin_), "scan", f"dir:{root}", "-o", "cyclonedx-json", "-q"], timeout, None)
    doc = _json(out)
    if err or doc is None:
        return {"ok": False, "error_kind": "run", "error": err or "salida no interpretable"}
    ver_raw, _ = _run([str(bin_), "version", "-o", "json"], 30, None)
    return {"ok": True, "raw": out, "observation": parse_syft(doc, _json(ver_raw) or {}, scope=scope, timestamp=timestamp, artifact_digest=artifact_digest)}


def run_grype(root: Path, scanners_dir: Optional[Path], *, timeout: float, scope: str, timestamp: str, artifact_digest: Optional[str], db_dir: Optional[str]) -> dict:
    bin_ = find_tool(scanners_dir, "grype")
    if bin_ is None:
        return {"ok": False, "error_kind": "not_installed", "error": "grype no está instalado en scanners_dir"}
    db_raw, _ = _run([str(bin_), "db", "status", "-o", "json"], 30, db_dir)
    db = _json(db_raw) or {}
    if not db.get("valid"):
        return {"ok": False, "error_kind": "advisory_db", "error": "la base de avisos de grype no es válida o no existe; la sonda no descarga nada"}
    out, err = _run([str(bin_), f"dir:{root}", "-o", "json", "-q"], timeout, db_dir)
    doc = _json(out)
    if err or doc is None:
        return {"ok": False, "error_kind": "run", "error": err or "salida no interpretable"}
    ver_raw, _ = _run([str(bin_), "version", "-o", "json"], 30, db_dir)
    return {"ok": True, "raw": out, "observation": parse_grype(doc, _json(ver_raw) or {}, db, scope=scope, timestamp=timestamp, artifact_digest=artifact_digest)}


def vulnerability_table(findings: list[dict]) -> list[dict]:
    """Una fila por vulnerabilidad única (CVE si existe, si no el id del aviso), con avisos, severidad máxima y librerías afectadas."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "negligible": 4, "unknown": 5}
    rows: dict[str, dict] = {}
    for f in findings:
        key = (f.get("cves") or [f.get("id")])[0]
        r = rows.setdefault(key, {"vulnerability": key, "advisories": set(), "severity": "unknown", "packages": set()})
        r["advisories"].add(f.get("id"))
        r["packages"].add(f"{f.get('package')} {f.get('version')}")
        if order.get(f.get("severity"), 5) < order[r["severity"]]:
            r["severity"] = f.get("severity")
    return sorted(({**r, "advisories": sorted(map(str, r["advisories"])), "packages": sorted(r["packages"])} for r in rows.values()),
                  key=lambda r: (order.get(r["severity"], 5), r["vulnerability"]))
