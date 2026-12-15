"""Registro de checks y de herramientas MCP (SPEC §7)."""
from __future__ import annotations

from .checks.base import ValidationCheck

TOOL_BY_CHECK = {
    "M01": "validate_data_inventory",
    "M02": "validate_observability_exposure",
    "M03": "validate_test_data",
    "M04": "validate_password_storage",
    "M05": "validate_authorization",
    "M06": "validate_backups_restore",
    "M07": "validate_data_subject_rights",
    "M08": "validate_purpose_prerequisites",
    "M09": "validate_erasure_restriction",
    "M10": "validate_processing_destinations",
    "M11": "validate_crypto_secrets",
    "M12": "validate_required_assessments",
}

_REGISTRY: dict[str, ValidationCheck] = {}


def register(check: ValidationCheck) -> ValidationCheck:
    _REGISTRY[check.check_id] = check
    return check


def get_check(check_id: str) -> ValidationCheck:
    load_all()
    return _REGISTRY[check_id]


def implemented_checks() -> dict[str, ValidationCheck]:
    load_all()
    return dict(_REGISTRY)


def load_all() -> None:
    import importlib

    for mod in (
        "m01_inventory", "m02_observability", "m03_test_data", "m04_passwords",
        "m05_authorization", "m06_backups", "m07_rights", "m08_purpose",
        "m09_erasure", "m10_destinations", "m11_crypto", "m12_documents",
    ):
        try:
            importlib.import_module(f"verificador_mcp.checks.{mod}")
        except ModuleNotFoundError as e:
            if e.name != f"verificador_mcp.checks.{mod}":
                raise
