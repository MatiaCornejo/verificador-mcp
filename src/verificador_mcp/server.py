"""Servidor MCP: 12 herramientas de verificación + fichas + trazabilidad + capacidades (SPEC §7, §28)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Literal, Optional

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .capabilities import build_capabilities
from . import PRODUCT_VERSION
from .card import run_card
from .control import run_control
from .surface import run_surface_coverage
from .catalog import Catalog
from .config import ScopeError, TargetProfile, load_profile
from .contracts import CardRequest, CheckRequest, ControlRequest, SurfaceRequest, TraceabilityRequest, CheckResult, CardResult, ControlResult
from .evidence_templates import build_evidence_template
from .inputs import build_global_policy, build_template
from .inputs import plan_verification as _plan_verification
from .inputs import validate_input_file as _validate_input_file
from .registry import TOOL_BY_CHECK, load_all
from .reporting import read_report
from .runner import _ID, PolicyError, load_reference, run_check
from .traceability import run_traceability

from .standards import DEFAULT_DIR
DEFAULT_CATALOG = DEFAULT_DIR.parent / "CATALOGO_VALIDACIONES_MCP.json"
Mode = Literal["inspect", "isolated_test"]


class StrictServer(MCPServer):
    """Rechaza argumentos no declarados (el SDK los ignora en silencio; SPEC §8.1)."""

    async def call_tool(self, name: str, arguments: dict[str, Any], context=None):  # type: ignore[override]
        tool = self._tool_manager.get_tool(name)
        if tool is not None:
            extra = set(arguments or {}) - set(tool.parameters.get("properties", {}))
            if extra:
                raise ToolError(f"argumentos no permitidos: {sorted(extra)}")
        return await super().call_tool(name, arguments, context)


def _guard(fn: Callable[[], Any]) -> Any:
    try:
        from .redaction import sanitize
        from pydantic import BaseModel
        result = fn()
        if isinstance(result, BaseModel):
            return type(result).model_validate(sanitize(result.model_dump(mode="json")))
        return sanitize(result)
    except (PolicyError, ScopeError, ValueError) as e:
        from .redaction import redact
        raise ToolError(redact(str(e))) from None


def create_server(profile: TargetProfile, catalog_path: Optional[Path] = None) -> MCPServer:
    load_all()
    catalog = Catalog(catalog_path or Path(os.environ.get("VERIFICADOR_CATALOG", DEFAULT_CATALOG)))
    errs = catalog.integrity_errors()
    if errs:
        raise RuntimeError(f"catálogo inconsistente: {errs}")
    srv = StrictServer("verificador-mcp", instructions=(
        "Verificador de controles técnicos de protección de datos. No emite conclusiones jurídicas: "
        "legal_conclusion siempre es not_determined. Falta de evidencia nunca es 'pass'."))

    def make_check_tool(check_id: str, tool_name: str):
        def tool(target_id: str, scope_id: str, reference_set_id: str, mode: Mode = "inspect",
                 evidence_set_id: Optional[str] = None, test_profile_id: Optional[str] = None) -> CheckResult:
            def go():
                req = CheckRequest(target_id=target_id, scope_id=scope_id, mode=mode, reference_set_id=reference_set_id,
                                   evidence_set_id=evidence_set_id, test_profile_id=test_profile_id)
                res, _cases, _ctx = run_check(profile, req, check_id, catalog)
                return res
            return _guard(go)
        tool.__name__ = tool_name
        return tool

    for cid, name in TOOL_BY_CHECK.items():
        srv.add_tool(make_check_tool(cid, name), name=name, structured_output=True,
                     description=f"Ejecuta el check {cid} (read-only salvo isolated_test autorizado). Ver docs/tools/{name}.md.")

    @srv.tool(structured_output=True)
    def validate_priority_card(target_id: str, scope_id: str, reference_set_id: str, card_id: str, mode: Mode = "inspect",
                               evidence_set_id: Optional[str] = None, test_profile_id: Optional[str] = None,
                               point_ids: Optional[list[str]] = None) -> CardResult:
        """Evalúa una ficha F01..F10 (o un subconjunto de puntos) orquestando los checks M pertinentes."""
        def go():
            req = CardRequest(target_id=target_id, scope_id=scope_id, mode=mode, reference_set_id=reference_set_id,
                              evidence_set_id=evidence_set_id, test_profile_id=test_profile_id, card_id=card_id, point_ids=point_ids)
            res, _ = run_card(profile, req, catalog)
            return res
        return _guard(go)

    @srv.tool(structured_output=True)
    def validate_control(target_id: str, scope_id: str, reference_set_id: str, control_id: str, mode: Mode = "inspect",
                         evidence_set_id: Optional[str] = None, test_profile_id: Optional[str] = None) -> ControlResult:
        """Evalúa un control legal C01..C27 sobre las reglas técnicas mapeadas a ese control."""
        def go():
            req = ControlRequest(target_id=target_id, scope_id=scope_id, mode=mode, reference_set_id=reference_set_id,
                                 evidence_set_id=evidence_set_id, test_profile_id=test_profile_id, control_id=control_id)
            res, _ = run_control(profile, req, catalog)
            return res
        return _guard(go)

    @srv.tool(structured_output=True)
    def validate_surface_coverage(target_id: str, scope_id: str, reference_set_id: str, mode: Mode = "inspect",
                                  evidence_set_id: Optional[str] = None, test_profile_id: Optional[str] = None,
                                  platforms: Optional[list[Literal["web", "api", "mobile", "desktop"]]] = None) -> dict[str, Any]:
        """Evalúa cada superficie WEB01..DSK10 sólo con los casos que declaran su plataforma."""
        def go():
            req = SurfaceRequest(target_id=target_id, scope_id=scope_id, mode=mode, reference_set_id=reference_set_id,
                                 evidence_set_id=evidence_set_id, test_profile_id=test_profile_id, platforms=platforms)
            return run_surface_coverage(profile, req, catalog)
        return _guard(go)

    @srv.tool(structured_output=True)
    def validate_control_traceability(target_id: str, scope_id: str, reference_set_id: str, mode: Mode = "inspect",
                                     evidence_set_id: Optional[str] = None, test_profile_id: Optional[str] = None,
                                     card_ids: Optional[list[str]] = None, mapping_ids: Optional[list[str]] = None,
                                     platforms: Optional[list[Literal["web", "api", "mobile", "desktop"]]] = None) -> dict[str, Any]:
        """Verifica integridad de enlaces obligación→ficha→requisito→regla→caso→evidencia (propiedad documental)."""
        def go():
            req = TraceabilityRequest(target_id=target_id, scope_id=scope_id, mode=mode, reference_set_id=reference_set_id,
                                      evidence_set_id=evidence_set_id, test_profile_id=test_profile_id,
                                      card_ids=card_ids, mapping_ids=mapping_ids, platforms=platforms)
            return run_traceability(profile, req, catalog)
        return _guard(go)

    @srv.tool(structured_output=True)
    def list_validation_capabilities(target_id: str) -> dict[str, Any]:
        """Qué puede comprobar realmente cada herramienta, punto de ficha y superficie, y con qué límites."""
        def go():
            if target_id != profile.target_id:
                raise PolicyError(f"target_id desconocido: {target_id!r}")
            return build_capabilities(profile, catalog)
        return _guard(go)

    @srv.tool(structured_output=True)
    def get_global_policy(target_id: str) -> dict[str, Any]:
        """Política global fija del verificador (agregación, reglas no negociables, sondas, archivos de evidencia)."""
        def go():
            if target_id != profile.target_id:
                raise PolicyError(f"target_id desconocido: {target_id!r}")
            return build_global_policy()
        return _guard(go)

    @srv.tool(structured_output=True)
    def get_input_template(target_id: str, level: Literal["organization", "project"],
                           checks: Optional[list[str]] = None) -> dict[str, Any]:
        """Plantilla (sin valores) de lo que debe aportar el operador a nivel organización o proyecto. No escribe archivos."""
        def go():
            if target_id != profile.target_id:
                raise PolicyError(f"target_id desconocido: {target_id!r}")
            return build_template(level, checks)
        return _guard(go)

    @srv.tool(structured_output=True)
    def get_evidence_template(target_id: str, check: str, scope_id: str, reference_set_id: Optional[str] = None,
                              kinds: Optional[list[str]] = None) -> dict[str, Any]:
        """Plantillas de evidencia aportada de un check (casos `template: true` sin valores; nunca producen pass). Con reference_set_id genera los casos de la matriz M05 y de roles privilegiados. No escribe archivos ni ejecuta pruebas."""
        def go():
            if target_id != profile.target_id:
                raise PolicyError(f"target_id desconocido: {target_id!r}")
            for label, value in (("scope_id", scope_id), ("reference_set_id", reference_set_id)):
                if value is not None and not _ID.match(value):
                    raise PolicyError(f"{label} con formato no permitido")
            if check.upper() not in profile.allowed_checks:
                raise PolicyError(f"{check} no está en allowed_checks del perfil")
            reference = load_reference(profile, reference_set_id)[0] if reference_set_id else None
            return build_evidence_template(check, scope_id, reference, kinds)
        return _guard(go)

    @srv.tool(structured_output=True)
    def validate_input_file(target_id: str, level: Literal["organization", "project"], reference_set_id: str,
                                 checks: Optional[list[str]] = None) -> dict[str, Any]:
        """Valida un archivo de referencia ya completado (forma, tipos, nivel y pendientes). No lo modifica."""
        def go():
            if target_id != profile.target_id:
                raise PolicyError(f"target_id desconocido: {target_id!r}")
            return _validate_input_file(profile.reference_root, level, reference_set_id, checks)
        return _guard(go)

    @srv.tool(structured_output=True)
    def plan_verification(target_id: str, reference_set_id: str, evidence_set_id: Optional[str] = None,
                               checks: Optional[list[str]] = None) -> dict[str, Any]:
        """Qué falta antes de ejecutar: referencias por nivel, archivos de evidencia y sondas no disponibles. No ejecuta checks."""
        def go():
            if target_id != profile.target_id:
                raise PolicyError(f"target_id desconocido: {target_id!r}")
            return _plan_verification(profile, reference_set_id, evidence_set_id, checks)
        return _guard(go)

    @srv.resource("report://{report_id}")
    def report(report_id: str) -> str:
        """Recupera result.json de un reporte por su UUID."""
        try:
            return json.dumps(read_report(profile.reports_root, report_id, target=profile.target_id,
                                          scopes=profile.report_scopes, checks=profile.allowed_checks), ensure_ascii=False)
        except (ValueError, OSError, ScopeError):
            raise ValueError("report_id inválido o inexistente") from None

    if profile.project_analysis_enabled:
        from .project import register_project
        register_project(srv, profile, catalog, _guard)
    if profile.remediation_enabled:
        from .remediation.tools import register_tools
        register_tools(srv, profile)
    return srv


def main(argv: Optional[list[str]] = None) -> None:
    import argparse

    ap = argparse.ArgumentParser(prog="verificador-mcp")
    ap.add_argument("--version", action="version", version="%(prog)s " + PRODUCT_VERSION)
    ap.add_argument("--profile", default=os.environ.get("VERIFICADOR_PROFILE"), help="ruta al target.toml del operador")
    args = ap.parse_args(argv)
    if not args.profile:
        ap.error("falta --profile o VERIFICADOR_PROFILE")
    create_server(load_profile(Path(args.profile))).run("stdio")
