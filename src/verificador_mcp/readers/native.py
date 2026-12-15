"""Lectores estáticos de artefactos nativos: Android, iOS y escritorio (SPEC §23).

Sólo inspección de archivos de configuración. Nada aquí prueba comportamiento en
dispositivo o sistema operativo: eso exige conector que no se entrega.
"""
from __future__ import annotations

import plistlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Iterable

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
NATIVE_LIMIT = (
    "Móvil/escritorio: sólo inspección estática de manifiestos y configuración; "
    "no hay conector de dispositivo/OS, por lo que sandbox, clipboard, IPC y permisos en ejecución no se probaron."
)


@dataclass(frozen=True)
class NativeObs:
    platform: str  # mobile | desktop
    os: str  # android | ios | electron
    kind: str  # permission | backup | cleartext | debuggable | exported | ats | usage | insecure_flag | update_feed
    key: str
    value: str
    locator: str


def _safe_xml(data: bytes):
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        return None  # evita expansión de entidades
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        return None


def read_native(files: Iterable[tuple[str, bytes]]) -> list[NativeObs]:
    out: list[NativeObs] = []
    for rel, data in files:
        low = rel.lower()
        name = low.rsplit("/", 1)[-1]
        if name == "androidmanifest.xml":
            root = _safe_xml(data)
            if root is None:
                continue
            for p in root.iter("uses-permission"):
                out.append(NativeObs("mobile", "android", "permission", p.get(ANDROID_NS + "name", ""), "declared", rel))
            app = root.find("application")
            if app is not None:
                out.append(NativeObs("mobile", "android", "backup", "allowBackup", app.get(ANDROID_NS + "allowBackup", "default(true)"), rel))
                out.append(NativeObs("mobile", "android", "cleartext", "usesCleartextTraffic", app.get(ANDROID_NS + "usesCleartextTraffic", "default"), rel))
                out.append(NativeObs("mobile", "android", "debuggable", "debuggable", app.get(ANDROID_NS + "debuggable", "false"), rel))
                for comp in list(app):
                    if comp.tag in {"activity", "service", "receiver", "provider"}:
                        exported = comp.get(ANDROID_NS + "exported")
                        has_filter = comp.find("intent-filter") is not None
                        if exported == "true" or (exported is None and has_filter):
                            out.append(NativeObs("mobile", "android", "exported", comp.get(ANDROID_NS + "name", comp.tag),
                                                 f"permission={comp.get(ANDROID_NS + 'permission', 'none')}", rel))
        elif name == "info.plist":
            try:
                pl = plistlib.loads(data)
            except Exception:
                continue
            ats = (pl.get("NSAppTransportSecurity") or {}) if isinstance(pl, dict) else {}
            if ats.get("NSAllowsArbitraryLoads") is True:
                out.append(NativeObs("mobile", "ios", "ats", "NSAllowsArbitraryLoads", "true", rel))
            for k, v in (pl.items() if isinstance(pl, dict) else []):
                if k.startswith("NS") and k.endswith("UsageDescription"):
                    out.append(NativeObs("mobile", "ios", "usage", k, str(v)[:80], rel))
        elif name in {"package.json", "main.js", "main.ts", "electron-builder.yml", "electron-builder.json"} or low.endswith(("main/index.js", "main/index.ts")):
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            for ln, line in enumerate(text.splitlines(), 1):
                for pat, key in (
                    (r"nodeIntegration\s*:\s*true", "nodeIntegration=true"),
                    (r"contextIsolation\s*:\s*false", "contextIsolation=false"),
                    (r"webSecurity\s*:\s*false", "webSecurity=false"),
                ):
                    if re.search(pat, line):
                        out.append(NativeObs("desktop", "electron", "insecure_flag", key, "true", f"{rel}:{ln}"))
                m = re.search(r"""(?:url|feedURL|publish)\W+['"]?(http://[^\s'",]+)""", line)
                if m:
                    out.append(NativeObs("desktop", "electron", "update_feed", "http-update-feed", m.group(1), f"{rel}:{ln}"))
    return out
