"""Redacción de secretos y datos personales antes de formar el reporte (SPEC §23)."""
from __future__ import annotations

import json
import re

# Detectores declarados y acotados; un candidato ambiguo debe ir a revisión, no a fallo.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("BEARER", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("KV_SECRET", re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token)\b(\s*[:=]\s*)(['\"]?)[^\s'\",;]{4,}\3")),
    ("RUT", re.compile(r"\b\d{1,2}\.?\d{3}\.?\d{3}-[\dkK]\b")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@(?=[A-Za-z])[\w-]+\.[\w.-]+\b")),  # dominio que empieza por letra: `pkg@1.2.3` (purl/versión) no es un correo
]


_KEY = re.compile(r"(?i)^(?:[\w-]*?(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)|stored)$")
_QUOTED = re.compile(r"""(?i)(["'](?:[\w-]+[_-])?(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|stored|private[_-]?key)["']\s*:\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,}]+)""")


def sanitize(value):
    if isinstance(value, dict):
        return {k: "[REDACTED:KV_SECRET]" if v is not None and (_KEY.search(str(k)) or k == "synthetic_passwords") else sanitize(v)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        return redact(value)
    return value


def redact(text: str) -> str:
    if text.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(text)
            cleaned = sanitize(data)
            return json.dumps(cleaned, ensure_ascii=False) if data != cleaned or _QUOTED.search(text) else text
        except (ValueError, RecursionError):
            pass
    text = _QUOTED.sub(lambda m: m[1] + '"[REDACTED:KV_SECRET]"', text)
    return _redact_text(text)


def _redact_text(text: str) -> str:
    """Sustituye coincidencias por `[REDACTED:<tipo>]`; nunca conserva el valor."""
    for name, pat in _PATTERNS:
        if name == "KV_SECRET":
            text = pat.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED:{name}]", text)
        else:
            text = pat.sub(f"[REDACTED:{name}]", text)
    return text


def find_kinds(text: str) -> list[str]:
    """Tipos de coincidencia presentes, sin devolver los valores."""
    return [name for name, pat in _PATTERNS if pat.search(text) or (name == "KV_SECRET" and _QUOTED.search(text))]
