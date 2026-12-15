"""Registro de las sondas HTTP por caso (SPEC §23): cada ID fija el check permitido, el archivo de evidencia que alimenta y los `kind` que puede producir.

Son datos puros (sin importaciones): `probes/__init__.py` los une a las sondas que no son HTTP (`tls-handshake`, `sbom-syft`, `sca-grype`).
La sonda ejecuta acciones sintéticas que declara el operador en `reference.<check>.probe_cases`; el cliente nunca pasa un comando ni una URL.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HttpProbe:
    probe_id: str
    check_id: str
    file: str  # archivo `evidence-cases/1` equivalente cuyas reglas alimenta
    kinds: frozenset
    runner: str = "http"  # http (casos HTTP del operador) | seed (siembra de canarios + lectura de sinks) | restore (ejecutable fijado por el operador)


HTTP_PROBES: dict[str, HttpProbe] = {}


def _reg(probe_id: str, check_id: str, file: str, *kinds: str, runner: str = "http") -> None:
    HTTP_PROBES[probe_id] = HttpProbe(probe_id, check_id, file, frozenset(kinds), runner)


_reg("authz-probe", "M05", "authz-cases.json", "cross_subject", "cross_tenant", "field_overexposure", "mass_assignment", "purpose_bypass", "stale_authorization", "positive_control", "insufficient_role")
_reg("precondition-probe", "M08", "precondition-cases.json", "precondition", "positive_control")
_reg("consent-probe", "M08", "consent-cases.json", "consent_sequence", "atomicity", "deferred_job", "notice_link")
_reg("rights-probe", "M07", "rights-cases.json", "receipt", "delivery", "deadline", "right_execution", "idempotency", "identity_review", "opposition", "blocking")
_reg("erasure-probe", "M09", "erasure-cases.json", "copy_state", "receipt", "control_subject", "positive_control", "idempotency", "restore")
_reg("crypto-probe", "M11", "crypto-cases.json", "key_rotation", "decrypt_permission", "tamper", "credential_revocation")
_reg("audit-probe", "M02", "observability-cases.json", "audit_tamper")
_reg("incident-probe", "M12", "m12-cases.json", "incident_signal", "human_channel")
_reg("egress-probe", "M10", "traffic-cases.json", "outbound", "blocking_test")
_reg("seed-canary-routes", "M02", "", "canary_seed", runner="seed")
_reg("restore-test", "M06", "backup-cases.json", "restore_test", runner="restore")
