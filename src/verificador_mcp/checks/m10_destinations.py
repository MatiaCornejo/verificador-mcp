"""M10: destinos y transferencias (SPEC §19)."""
from __future__ import annotations

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers import destinations as D
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import absent, operator_sdk_table, package_destinations


class M10(ValidationCheck):
    check_id = "M10"
    version = "1.1.0"
    method = "A+S"
    inputs = ("reference.M10.approved", "código/config del repositorio", "evidence: traffic-cases.json (evidence-cases/1)")
    rules = (
        RuleSpec("M10.UNREGISTERED_DESTINATION", "Todo destino observado está en la allowlist.", ("reference.M10.approved", "repositorio"),
                 recommendation="Registrar y aprobar el destino o retirarlo."),
        RuleSpec("M10.DESTINATION_SCOPE_MISMATCH", "Los campos enviados están dentro del alcance aprobado del destino.", ("traffic-cases.json",)),
        RuleSpec("M10.UNKNOWN_PROCESSING_LOCATION", "Cada destino aprobado documenta su ubicación de tratamiento.", ("reference.M10.approved",),
                 human_review="La persona decide si hay transferencia internacional y qué mecanismo aplica; la ubicación no se infiere de IP/DNS."),
        RuleSpec("M10.REGION_OUTSIDE_ALLOWED", "Las regiones de cada destino aprobado (principal, réplicas, soporte y subencargados) están dentro de las regiones permitidas por el operador.",
                 ("reference.M10.approved", "reference.M10.allowed_regions"), optional=True,
                 extension="G12; la propuesta pide contrastar destinos con las regiones permitidas y modelar soporte, subencargados y réplicas",
                 human_review="Si hay transferencia internacional y qué mecanismo aplica lo decide una persona; la región no se infiere de IP/DNS."),
        RuleSpec("M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE", "Todo destino declarado como encargado consigna el contenido mínimo del contrato y la autorización de subencargados.",
                 ("reference.M10.approved",), optional=True, extension="art. 15 bis: el contrato debe establecer objeto, duración, finalidad, tipo de datos, categorías de titulares y derechos y obligaciones; la delegación exige autorización específica y escrita",
                 human_review="La suficiencia jurídica del contrato la revisa una persona; solo se comprueba que los elementos existan."),
        RuleSpec("M10.PROVIDER_OVERSIGHT_INCOMPLETE", "Todo encargado declarado consigna contacto y vías para incidentes y derechos.", ("reference.M10.approved",), optional=True,
                 extension="SPEC §29 F08.I05 (registros, contacto y evidencia de incidentes y derechos vinculados)", human_review="La suficiencia de la supervisión no se deduce de su presencia."),
        RuleSpec("M10.UNAPPROVED_DESTINATION_NOT_BLOCKED", "Un destino no aprobado se bloquea antes de enviar datos.", ("traffic-cases.json",), probe_id="egress-probe",
                 human_review="Una alerta posterior es detección, no prevención."),
        RuleSpec("M10.CONFIG_ACTIVE_AFTER_EXIT", "Tras la baja sintética del proveedor no quedan configuración ni credenciales activas.", ("traffic-cases.json",), optional=True, human_review="El borrado del proveedor requiere alcance y recibo verificables."),
        RuleSpec("M10.REDIRECT_TO_FOREIGN_DESTINATION", "Una redirección no deriva datos o credenciales a un destino no aprobado.", ("traffic-cases.json", "reference.M10.approved"), optional=True),
        # Sin `probe_id`: egress-probe no produce el kind `redirect` (probes/registry.py:35); la regla se evalúa solo sobre evidencia aportada.
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        approved = ctx.ref.get("approved", [])
        keys = [a["destination_key"] for a in approved]
        files = list(ctx.repo_files())
        custom = operator_sdk_table(ctx)
        obs = D.find_destinations(files, ctx.ref.get("ignore_hosts", []), builtin_sdk=not custom)
        ctx.limit(D.OPERATOR_SDK_LIMIT if custom else D.DECLARED_LIMIT)
        seen = {}
        for o in obs:
            prev = seen.get(o.destination_key)
            if prev is None or (prev.in_comment and not o.in_comment):  # una conexión real prevalece sobre una mención en comentario
                seen[o.destination_key] = o
        pkgs = package_destinations(ctx)
        examined = any(rel.lower().endswith(tuple(D.SOURCE_EXTS)) for rel, _ in files)
        wildcard = [k for k in keys if k.strip() in ("*", "**", "*.*")]
        if not approved and not seen and not pkgs:
            ctx.case("M10.UNREGISTERED_DESTINATION", S.inconclusive, "destinos comparados con allowlist", "sin allowlist ni destinos reconocidos", reason="entradas vacías")
        elif approved and not seen and not pkgs and not examined:
            ctx.case("M10.UNREGISTERED_DESTINATION", S.inconclusive, "destinos observados comparados con la allowlist",
                     "el repositorio no contiene ningún archivo de código o configuración examinable: no puede afirmarse que los destinos estén controlados", reason="repositorio vacío")
        else:
            bad = False
            for k, o in sorted(seen.items()):
                if not D.matches(k, keys):
                    bad = True
                    if o.in_comment:
                        ctx.case("M10.UNREGISTERED_DESTINATION", S.review_required, "destino en allowlist", f"destino {k} mencionado solo en un comentario de {o.locator} (no es una conexión observada)", evidence_ids=[o.locator])
                    else:
                        ctx.case("M10.UNREGISTERED_DESTINATION", S.failed, "destino en allowlist", f"destino {k} no aprobado, en {o.locator}", evidence_ids=[o.locator])
            for k in wildcard:
                bad = True
                ctx.case("M10.UNREGISTERED_DESTINATION", S.review_required, "allowlist sin comodín global", f"la allowlist contiene el comodín {k!r}: aprueba cualquier destino y deja la comparación sin efecto")
            if not bad:
                ctx.case("M10.UNREGISTERED_DESTINATION", S.passed, "destinos aprobados", f"{len(seen)} destino(s) observados, todos en la allowlist")
        for dest, pkg, loc in pkgs:  # dependencia o importación que el operador asocia a un destino (M10.sdk_table): indicio, no tráfico
            if not D.matches(dest, keys) and not any(D.matches(k, [dest]) for k in keys):
                ctx.case("M10.UNREGISTERED_DESTINATION", S.review_required, "destino en allowlist", f"destino {dest} (paquete {pkg}, según M10.sdk_table) no aprobado; declarado en {loc}", evidence_ids=[loc])
        for a in approved:
            documented = a.get("region") and a.get("region_source") == "documented"
            ctx.case("M10.UNKNOWN_PROCESSING_LOCATION", S.passed if documented else S.review_required, "ubicación documentada",
                     f"{a['destination_key']}: " + ("ubicación documentada" if documented else "ubicación desconocida o inferida (no se deduce de IP/DNS)"))
        no_role = [a["destination_key"] for a in approved if not a.get("role")]
        if no_role:
            ctx.limit(f"Contrato y supervisión del proveedor no evaluados para destinos sin `role` declarado: {', '.join(no_role)} (solo se evalúan los marcados `role: processor`).")
        self._regions(ctx, approved)
        self._contracts(ctx, approved)
        self._oversight(ctx, approved)
        cases, problem = ctx.envelope("traffic-cases.json")
        if problem:
            ctx.case("M10.DESTINATION_SCOPE_MISMATCH", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
        P, ev = O.provided_report, [ctx.evidence_id("traffic-cases.json")]
        for c in cases or []:
            kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
            if kind == "outbound":
                a = next((x for x in approved if D.matches(o.get("destination", ""), [x["destination_key"]])), None)
                if a is None:
                    ctx.case("M10.UNREGISTERED_DESTINATION", S.failed, "destino en allowlist", f"{cid}: tráfico a {o.get('destination')} no aprobado", P, ev, key=cid)
                    continue
                if absent(o, "fields"):
                    ctx.case("M10.DESTINATION_SCOPE_MISMATCH", S.inconclusive, "campos enviados observados", f"{cid}: el caso no trae `fields`; sin observarlos no se concluye el alcance", P, ev, reason="sin observación", key=cid)
                    continue
                extra = sorted(set(o.get("fields", [])) - set(a.get("fields", [])))
                ctx.case("M10.DESTINATION_SCOPE_MISMATCH", S.failed if extra else S.passed, "campos ⊆ alcance aprobado",
                         f"{cid}: " + (f"{o['destination']} recibe campos fuera de alcance {extra}" if extra else f"{o['destination']} dentro de alcance"), P, ev, key=cid)
            elif kind == "blocking_test":
                if o.get("blocked_before_send"):
                    ctx.case("M10.UNAPPROVED_DESTINATION_NOT_BLOCKED", S.passed, "bloqueado antes de enviar", f"{cid}: bloqueado antes del envío", P, ev, key=cid)
                else:
                    ctx.case("M10.UNAPPROVED_DESTINATION_NOT_BLOCKED", S.failed, "bloqueado antes de enviar",
                             f"{cid}: no se bloqueó antes de enviar" + ("; sólo hubo alerta posterior (detección, no prevención)" if o.get("alert_after") else ""), P, ev, key=cid)
            elif kind == "redirect":
                final = o.get("final_destination", "")
                ok = bool(final) and any(D.matches(final, [x["destination_key"]]) for x in approved)
                if not final:
                    ctx.case("M10.REDIRECT_TO_FOREIGN_DESTINATION", S.inconclusive, "destino final de la redirección", f"{cid}: sin destino final observado", P, ev, reason="sin observación", key=cid)
                else:
                    ctx.case("M10.REDIRECT_TO_FOREIGN_DESTINATION", S.passed if ok else S.failed, "destino final aprobado",
                             f"{cid}: la redirección termina en {final}" + ("" if ok else " (no aprobado)"), P, ev, key=cid)
            elif kind != "provider_exit":
                ctx.limit(f"caso {cid} con kind desconocido ignorado")

    @staticmethod
    def _oversight(ctx: Ctx, approved: list) -> None:
        """SPEC F08.I05: contacto y vías de incidentes y derechos del encargado (solo si el operador lo declara `role: processor`)."""
        for a in approved:
            if a.get("role") == "processor":
                ctx.metadata_case("M10.PROVIDER_OVERSIGHT_INCOMPLETE", "Todo encargado declarado consigna contacto y vías para incidentes y derechos.", f"{a['destination_key']}", a,
                                  {"contact": "contacto", "incident_channel": "vía de incidentes", "rights_channel": "vía de derechos"}, O.static_inspection, key=a["destination_key"])

    CONTRACT_FIELDS = (("object", "objeto del encargo"), ("duration", "duración"), ("purpose", "finalidad"), ("data_types", "tipo de datos"),
                       ("data_subject_categories", "categorías de titulares"), ("rights_obligations", "derechos y obligaciones"))

    @classmethod
    def _contracts(cls, ctx: Ctx, approved: list) -> None:
        for a in approved:
            if a.get("role") != "processor":
                continue  # solo se evalúa lo que el operador declara encargado
            key, contract = a["destination_key"], a.get("contract") or {}
            miss = [label for k, label in cls.CONTRACT_FIELDS if not contract.get(k)]
            if a.get("subprocessors") and not contract.get("subprocessor_authorization"):
                miss.append("autorización específica y escrita de subencargados")
            ctx.case("M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE", S.review_required if miss else S.passed, "contrato con el contenido mínimo del art. 15 bis",
                     f"{key}: " + (f"faltan {miss}" if miss else "contenido mínimo presente (la suficiencia es humana)"), key=key)

    @staticmethod
    def _regions(ctx: Ctx, approved: list) -> None:
        allowed = ctx.ref.get("allowed_regions")
        if allowed is None:
            return
        ok = {str(r).lower() for r in allowed}
        for a in approved:
            regions = []
            if a.get("region") and a.get("region_source") == "documented":
                regions.append(("principal", a["region"]))
            regions += [("réplica", r) for r in a.get("replication_regions", [])] + [("soporte", r) for r in a.get("support_access", [])]
            for sp in a.get("subprocessors", []):
                regions.append((f"subencargado {sp.get('name', '?')}" if isinstance(sp, dict) else "subencargado", sp.get("region") if isinstance(sp, dict) else sp))
            outside = [f"{lbl}: {reg}" for lbl, reg in regions if not reg or str(reg).lower() not in ok]
            main_known = bool(a.get("region") and a.get("region_source") == "documented")
            key = a["destination_key"]
            if outside:
                ctx.case("M10.REGION_OUTSIDE_ALLOWED", S.review_required, "regiones dentro de allowed_regions",
                         f"{key}: fuera de las regiones permitidas {outside} (candidato a transferencia internacional; la decisión es humana)", key=key)
            elif not main_known:
                ctx.case("M10.REGION_OUTSIDE_ALLOWED", S.inconclusive, "región principal documentada", f"{key}: ubicación principal no documentada; no se infiere de IP/DNS",
                         reason="ubicación no documentada", key=key)
            else:
                ctx.case("M10.REGION_OUTSIDE_ALLOWED", S.passed, "regiones dentro de allowed_regions", f"{key}: {len(regions)} región(es), todas permitidas", key=key)

    def _extra(self, ctx: Ctx) -> None:
        cases, _ = ctx.envelope("traffic-cases.json")
        for c in cases or []:
            if c.get("kind") == "provider_exit":
                o, cid = c.get("observations", {}), str(c.get("case_id"))
                P, ev = O.provided_report, [ctx.evidence_id("traffic-cases.json")]
                bad = o.get("old_config_active") or o.get("credentials_valid")
                missing = absent(o, "old_config_active", "credentials_valid")
                if not bad and missing:  # una observación omitida no se lee como «retirada»; una activa observada falla igual
                    ctx.case("M10.CONFIG_ACTIVE_AFTER_EXIT", S.inconclusive, "configuración y credenciales observadas tras la baja",
                             f"{cid}: el caso no trae {missing}; sin observarlo no se concluye", P, ev, reason="sin observación", key=cid)
                    continue
                ctx.case("M10.CONFIG_ACTIVE_AFTER_EXIT", S.failed if bad else S.passed, "configuración y credenciales retiradas tras la baja",
                         f"{cid}: " + ("configuración o credenciales aún activas" if bad else "retiradas"), P, ev, key=cid)


register(M10())
