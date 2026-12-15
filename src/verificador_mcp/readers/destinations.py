"""Detección de destinos externos con patrones declarados (SPEC §10, §19).

Sólo reconoce URL literales y SDK de la tabla. Código dinámico queda como límite.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Iterable

URL = re.compile(r"""https?://([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::\d{2,5})?""")
SDK_PATTERNS = {
    "sdk:sentry": re.compile(r"\bsentry_sdk\b|@sentry/|io\.sentry"),
    "sdk:firebase": re.compile(r"\bfirebase_admin\b|firebase/app|com\.google\.firebase|FirebaseApp"),
    "sdk:mixpanel": re.compile(r"\bmixpanel\b", re.I),
    "sdk:segment": re.compile(r"analytics-node|segment\.analytics|\banalytics\.track\("),
    "sdk:stripe": re.compile(r"\bimport stripe\b|require\(['\"]stripe['\"]\)|com\.stripe"),
    "sdk:amplitude": re.compile(r"\bamplitude\b", re.I),
    "sdk:datadog": re.compile(r"\bddtrace\b|dd-trace|datadog", re.I),
}
IGNORED_HOSTS = {
    "localhost", "127.0.0.1", "0.0.0.0", "www.w3.org", "json-schema.org", "schemas.xmlsoap.org",
    "schemas.android.com", "www.apple.com", "apache.org", "maven.apache.org", "xmlns.jcp.org",
    "example.com", "example.org", "swagger.io", "spec.openapis.org",
}
SOURCE_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".swift", ".go", ".rb", ".php", ".cs",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".properties", ".xml", ".gradle", ".plist", ".cfg", ".conf",
    ".dart", ".svelte", ".vue", ".astro", ".sh", ".bash", ".rs", ".scala", ".kts", ".tf",
}
DECLARED_LIMIT = (
    "Destinos: sólo URL literales y SDK de la tabla declarada (sentry, firebase, mixpanel, "
    "segment, stripe, amplitude, datadog); construcción dinámica de URL no se reconoce."
)
OPERATOR_SDK_LIMIT = (
    "Destinos: URL literales y paquetes/SDK según la tabla M10.sdk_table del operador (los paquetes son un indicio, no tráfico observado); "
    "construcción dinámica de URL no se reconoce."
)


@dataclass(frozen=True)
class DestObs:
    component: str
    destination_key: str
    locator: str
    in_comment: bool = False  # la línea es solo un comentario: la mención no es una conexión


COMMENT_START = ("#", "//", "/*", "*", "<!--", "--", ";")


def component_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return parts[0] if len(parts) > 1 else "root"


def find_destinations(files: Iterable[tuple[str, bytes]], extra_ignored: Iterable[str] = (), builtin_sdk: bool = True) -> list[DestObs]:
    ignored = IGNORED_HOSTS | {h.lower() for h in extra_ignored}
    out: list[DestObs] = []
    for rel, data in files:
        if not any(rel.lower().endswith(e) for e in SOURCE_EXTS):
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        comp = component_of(rel)
        for ln, line in enumerate(text.splitlines(), 1):
            for m in URL.finditer(line):
                host = m.group(1).lower()
                if host in ignored or "." not in host and host != "localhost":
                    continue
                out.append(DestObs(comp, host, f"{rel}:{ln}", line.lstrip().startswith(COMMENT_START)))
            for key, pat in (SDK_PATTERNS.items() if builtin_sdk else ()):
                if pat.search(line):
                    out.append(DestObs(comp, key, f"{rel}:{ln}", line.lstrip().startswith(COMMENT_START)))
    return out


def matches(destination_key: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(destination_key, p) for p in patterns)
