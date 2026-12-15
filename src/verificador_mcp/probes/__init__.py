"""Sondas activas registradas. Sólo las listadas aquí existen realmente."""
from .registry import HTTP_PROBES

IMPLEMENTED_PROBES = {"tls-handshake", "sbom-syft", "sca-grype"} | set(HTTP_PROBES)
