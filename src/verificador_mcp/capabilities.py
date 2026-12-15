"""list_validation_capabilities: qué se puede comprobar realmente y con qué límites (SPEC §7, §28)."""
from __future__ import annotations

from . import PRODUCT_VERSION
from .catalog import Catalog
from .readers.code import packs as code_packs
from .config import TargetProfile
from .point_map import point_rules
from .probes import IMPLEMENTED_PROBES
from .registry import TOOL_BY_CHECK, implemented_checks

# Superficies con lector estático nativo real (resto: sólo evidencia aportada o sin soporte)
STATIC_NATIVE = {"MOB03": "M01 permisos", "MOB07": "M06 allowBackup", "MOB11": "M11 cleartext/ATS", "DSK06": "M11 secretos", "DSK07": "M11 feed http/flags"}


def build_capabilities(profile: TargetProfile, catalog: Catalog) -> dict:
    impl = implemented_checks()
    rules_probe = {r.rule_id: r.probe_id for c in impl.values() for r in c.rules}
    checks = []
    for cid in profile.allowed_checks:
        c = impl.get(cid)
        if not c:
            checks.append({"check_id": cid, "tool": TOOL_BY_CHECK[cid], "status": "unsupported", "reason": "no implementado"})
            continue
        cap = c.capabilities(profile)
        cap["tool"] = TOOL_BY_CHECK[cid]
        cap["status"] = "implemented"
        cap["active_tests_enabled"] = profile.active_tests_enabled
        checks.append(cap)
    points = []
    for p in catalog.points.values():
        fam, rules = point_rules(p["point_id"])
        probes = {rules_probe.get(r) for r in rules if rules_probe.get(r)}
        full_dynamic = all((not rules_probe.get(r)) or rules_probe[r] in IMPLEMENTED_PROBES for r in rules)
        points.append({
            "point_id": p["point_id"], "executor_family_id": fam, "rule_ids": rules,
            "inspect": "static_and_provided_evidence",
            "isolated_test": "supported" if (probes and full_dynamic) else ("not_available_no_probe" if probes else "not_applicable"),
            "missing_probes": sorted(x for x in probes if x not in IMPLEMENTED_PROBES),
            "requirement_coverage": "partial", "mapping_state": "agent_proposed",
            "enabled_checks": all(r.split(".")[0] in profile.allowed_checks for r in rules),
        })
    surfaces = []
    for plat in catalog.raw["platform_profiles"]:
        for s in plat["surfaces"]:
            native = plat["platform_id"] in ("mobile", "desktop")
            if s["surface_id"] in STATIC_NATIVE:
                lvl = "static_manifest_inspection_only"
            elif native:
                lvl = "provided_evidence_only_no_device_connector"
            else:
                lvl = "static_and_provided_evidence"
            surfaces.append({"surface_id": s["surface_id"], "platform": plat["platform_id"], "check_ids": s["check_ids"], "support": lvl,
                             "enabled": plat["platform_id"] in profile.platforms})
    return {
        "product_version": PRODUCT_VERSION, "target_id": profile.target_id, "platforms": profile.platforms, "active_tests_enabled": profile.active_tests_enabled,
        **({"remediation": {"schema": "rem/1.0", "automatic_closure": False,
                             "tools": ["get_remediation", "generate_remediation_plan", "suggest_code_changes",
                                       "generate_remediation_tests", "verify_remediation"],
                             "context_engine": "local", "context_levels": ["L0","L1","L2","L3","L4","L5"],
                             "comparison_rules": ["M04.FAST_HASH"]}} if profile.remediation_enabled else {}),
        "implemented_probes": sorted(IMPLEMENTED_PROBES), "checks": checks, "card_points": points, "platform_surfaces": surfaces,
        "code_packs": [{"pack": p.name, "extensions": list(p.extensions) + list(p.filenames), "recognizes": list(p.recognizes)} for p in code_packs()],
        "notes": [
            "Las sondas registradas requieren configuración y autorización. La evidencia aportada no equivale a un ensayo ejecutado.",
            "Móvil/escritorio: sin conector de dispositivo/OS; una prueba de API no cuenta para almacenamiento, permisos ni exposición nativa.",
            "El mapeo punto→regla es una propuesta (agent_proposed) y requiere revisión humana.",
        ],
    }
