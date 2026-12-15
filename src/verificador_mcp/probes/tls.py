"""Sonda TLS no destructiva (SPEC §20, §23). Nunca desactiva la verificación."""
from __future__ import annotations

import ipaddress
import socket
import ssl
import warnings
from pathlib import Path
from typing import Optional

BLOCKED_NETS = [ipaddress.ip_network(n) for n in ("169.254.0.0/16", "fe80::/10", "100.100.100.200/32")]
VERSION_ORDER = {"TLSv1": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}


class ProbeRefused(ValueError):
    pass


def resolve_target(host: str, port: int) -> str:
    """Resuelve una vez y rechaza metadata cloud/link-local (evita rebinding al conectar por IP)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ip = infos[0][4][0]
    addr = ipaddress.ip_address(ip)
    if any(addr in n for n in BLOCKED_NETS):
        raise ProbeRefused(f"destino {ip} bloqueado (metadata/link-local)")
    return ip


def probe_tls(host: str, port: int, *, timeout: float = 10.0, cafile: Optional[Path] = None) -> dict:
    """Handshake TLS con validación de certificado y nombre. Sin redirecciones."""
    out: dict = {"host": host, "port": port, "ok": False}
    try:
        ip = resolve_target(host, port)
    except ProbeRefused as e:
        out.update(error_kind="refused", error=str(e))
        return out
    except OSError as e:
        out.update(error_kind="connect", error=f"resolución fallida: {e}")
        return out
    ctx = ssl.create_default_context(cafile=str(cafile) if cafile else None)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                out.update(ok=True, version=s.version(), cipher=(s.cipher() or ("",))[0])
    except ssl.SSLCertVerificationError as e:
        out.update(error_kind="certificate", error=e.verify_message or str(e))
    except ssl.SSLError as e:
        out.update(error_kind="protocol", error=str(e))
    except OSError as e:
        out.update(error_kind="connect", error=str(e))
    return out


_FORCED = {"TLSv1": "TLSv1", "TLSv1.1": "TLSv1_1", "TLSv1.2": "TLSv1_2", "TLSv1.3": "TLSv1_3"}


def probe_tls_version(host: str, port: int, version: str, *, timeout: float = 10.0, cafile: Optional[Path] = None) -> dict:
    """¿El servidor acepta negociar exactamente `version`? Solo comprueba la aceptación de la versión: la verificación del certificado sigue activa.

    `accepted` es verdadero si el handshake se completó o si falló después de negociar la versión (certificado no confiable);
    es falso si el servidor la rechazó (alerta de protocolo). `error_kind = client_unsupported` si este cliente no puede hablar esa versión."""
    out: dict = {"host": host, "port": port, "forced_version": version, "ok": False, "accepted": False}
    try:
        ip = resolve_target(host, port)
    except ProbeRefused as e:
        out.update(error_kind="refused", error=str(e))
        return out
    except OSError as e:
        out.update(error_kind="connect", error=f"resolución fallida: {e}")
        return out
    ctx = ssl.create_default_context(cafile=str(cafile) if cafile else None)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tv = getattr(ssl.TLSVersion, _FORCED[version])
            if version in ("TLSv1", "TLSv1.1"):
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ctx.minimum_version = ctx.maximum_version = tv
    except (KeyError, ssl.SSLError, ValueError) as e:
        out.update(error_kind="client_unsupported", error=f"este cliente no puede negociar {version}: {e}")
        return out
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                out.update(ok=True, accepted=True, version=s.version())
    except ssl.SSLCertVerificationError as e:
        out.update(error_kind="certificate", accepted=True, error=e.verify_message or str(e))
    except ssl.SSLError as e:
        out.update(error_kind="protocol", error=str(e))
    except OSError as e:
        out.update(error_kind="connect", error=str(e))
    return out


def version_at_least(got: str, minimum: str) -> Optional[bool]:
    if got not in VERSION_ORDER or minimum not in VERSION_ORDER:
        return None
    return VERSION_ORDER[got] >= VERSION_ORDER[minimum]
