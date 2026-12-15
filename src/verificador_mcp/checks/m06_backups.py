"""M06: respaldos y restauración (SPEC §15)."""
from __future__ import annotations

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers.native import NATIVE_LIMIT, read_native
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import absent, as_int

_IN = ("backup-cases.json", "reference.M06.policy")


class M06(ValidationCheck):
    check_id = "M06"
    version = "1.2.0"
    method = "A+S"
    inputs = ("evidence: backup-cases.json (evidence-cases/1)", "reference.M06.policy (cifrado, retención, principales, rto_s)", "manifiestos nativos (backup de dispositivo)")
    rules = (
        RuleSpec("M06.BACKUP_JOB_FAILED", "Los jobs de respaldo del alcance terminan con éxito.", _IN),
        RuleSpec("M06.EXCESSIVE_BACKUP_ACCESS", "Sólo los principales aprobados acceden a las copias.", _IN),
        RuleSpec("M06.BACKUP_POLICY_MISMATCH", "La configuración de copias coincide con la baseline.", _IN, human_review="La retención propia de la baseline se revisa por persona."),
        RuleSpec("M06.DELETED_DATA_RESTORED", "Una restauración no sirve datos suprimidos/bloqueados.", _IN, probe_id="restore-test"),
        RuleSpec("M06.RECOVERY_OBJECTIVE_MISSED", "La restauración cumple el RTO aportado.", _IN, human_review="Las metas RPO/RTO las aprueba una persona.", probe_id="restore-test"),
        RuleSpec("M06.DEVICE_BACKUP_ENABLED", "El respaldo de dispositivo respeta las exclusiones del perfil.", ("manifiestos nativos", "reference.M06.device_backup_allowed"), optional=True),
        RuleSpec("M06.RECOVERY_DIFF", "Tras pérdida/alteración simulada se conserva evidencia y la recuperación coincide con la baseline.", ("backup-cases.json",), optional=True),
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        pol = ctx.ref.get("policy", {})
        cases, problem = ctx.envelope("backup-cases.json")
        if problem:
            ctx.case("M06.BACKUP_JOB_FAILED", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
        kind_rule = {"backup_job": "M06.BACKUP_JOB_FAILED", "backup_access": "M06.EXCESSIVE_BACKUP_ACCESS", "backup_policy": "M06.BACKUP_POLICY_MISMATCH",
                     "restore_test": "M06.DELETED_DATA_RESTORED"}
        for c in cases or []:
            ctx.guard(kind_rule.get(c.get("kind"), "M06.BACKUP_JOB_FAILED"), str(c.get("case_id")), self._case, ctx, c, pol, origin=O.provided_report, evidence_ids=[ctx.evidence_id("backup-cases.json")])
        self._native(ctx)

    def _case(self, ctx: Ctx, c: dict, pol: dict) -> None:
        ev = [ctx.evidence_id("backup-cases.json")]
        kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
        P = O.provided_report
        if kind == "backup_job":
            ok = o.get("status") == "success"
            maxage = pol.get("max_job_age_days")
            if ok and maxage is not None:
                age = self._age_days(o.get("completed_at"), o.get("reported_at"))
                if age is None:
                    ctx.case("M06.BACKUP_JOB_FAILED", S.inconclusive, "job exitoso y vigente", f"{cid}: sin `completed_at` o `reported_at` válidos; no se comprueba la antigüedad del respaldo",
                             P, ev, reason="sin fecha", key=cid)
                    return
                if age > int(maxage):
                    ctx.case("M06.BACKUP_JOB_FAILED", S.failed, f"último respaldo exitoso <= {maxage} días", f"{cid}: respaldo exitoso de hace {age} días (máximo {maxage})", P, ev, key=cid)
                    return
            elif ok:
                ctx.limit("M06.BACKUP_JOB_FAILED: la antigüedad del respaldo no se evalúa (la referencia no fija policy.max_job_age_days).")
            ctx.case("M06.BACKUP_JOB_FAILED", S.passed if ok else S.failed, "job exitoso", f"{cid}: estado {o.get('status')} ({o.get('completed_at', 's/f')})", P, ev, key=cid)
        elif kind == "backup_access":
            allowed = set(pol.get("allowed_principals", []))
            if not allowed:
                ctx.case("M06.EXCESSIVE_BACKUP_ACCESS", S.inconclusive, "lista de principales aprobados", f"{cid}: sin lista aprobada en la referencia", P, ev, reason="sin baseline", key=cid)
                return
            if absent(o, "principals"):
                ctx.case("M06.EXCESSIVE_BACKUP_ACCESS", S.inconclusive, "principales ⊆ aprobados", f"{cid}: el caso no trae `principals`; sin observar los accesos no se concluye",
                         P, ev, reason="sin observación", key=cid)
                return
            extra = sorted(set(o.get("principals", [])) - allowed)
            ctx.case("M06.EXCESSIVE_BACKUP_ACCESS", S.failed if extra else S.passed, "principales ⊆ aprobados", f"{cid}: " + (f"acceso excesivo {extra}" if extra else "accesos dentro de lo aprobado"), P, ev, key=cid)
        elif kind == "backup_policy":
            diffs, missing = [], []
            if "encrypted_required" in pol and absent(o, "encrypted"):
                missing.append("encrypted")  # cifrado no observado: no es un valor distinto de la baseline
            elif "encrypted_required" in pol and o.get("encrypted") != pol["encrypted_required"]:
                diffs.append(f"cifrado={o.get('encrypted')}")
            if "retention_days_max" in pol and (as_int(o.get("retention_days")) or 10**9) > pol["retention_days_max"]:
                diffs.append(f"retención={o.get('retention_days')}>{pol['retention_days_max']}")
            if "kms_key_required" in pol and o.get("kms_key") != pol["kms_key_required"]:
                diffs.append(f"clave={o.get('kms_key')!r} distinta de la exigida")
            if not any(k in pol for k in ("encrypted_required", "retention_days_max", "kms_key_required")):
                ctx.case("M06.BACKUP_POLICY_MISMATCH", S.inconclusive, "baseline de copias", f"{cid}: sin baseline", P, ev, reason="sin baseline", key=cid)
                return
            if missing and not diffs:
                ctx.case("M06.BACKUP_POLICY_MISMATCH", S.inconclusive, "configuración == baseline", f"{cid}: el caso no trae {missing}; sin observarlo no se concluye",
                         P, ev, reason="sin observación", key=cid)
                return
            ctx.case("M06.BACKUP_POLICY_MISMATCH", S.failed if diffs else S.passed, "configuración == baseline", f"{cid}: " + (", ".join(diffs) or "coincide"), P, ev, key=cid)
        elif kind == "restore_test":
            served = o.get("deleted_markers_served")
            order = o.get("suppressions_applied_before_open")
            expected = "supresiones antes de abrir el entorno y ningún marcador servido"
            if order is False or (isinstance(served, list) and served):
                status = S.failed
                detail = "supresiones posteriores a la apertura" if order is False else f"{len(served)} marcadores servidos"
            elif order is not True or not isinstance(served, list):
                status = S.inconclusive
                detail = "faltan observaciones válidas de deleted_markers_served o suppressions_applied_before_open"
            else:
                status = S.passed
                detail = "supresiones previas confirmadas y ningún marcador servido"
            ctx.case("M06.DELETED_DATA_RESTORED", status, expected, f"{cid}: {detail}", P, ev,
                     reason="sin observación" if status is S.inconclusive else None, key=cid)
            rto = pol.get("rto_s")
            dur = o.get("duration_s")
            # un informe aportado siempre se etiqueta «reportada»: el verificador no midió el ensayo aunque el archivo diga «medida»
            live = cid in ctx.live_keys  # restore-test: el verificador midió con reloj monotónico
            label = "medida" if live else "reportada"
            claim = " (el informe declara 'medida', pero no la acredita el verificador)" if o.get("duration_origin") == "measured" and not live else ""
            if rto is None or dur is None:
                ctx.case("M06.RECOVERY_OBJECTIVE_MISSED", S.inconclusive, "RTO y duración", f"{cid}: falta RTO de referencia o duración ({label})", P, ev, reason="sin objetivo", key=cid)
            elif isinstance(dur, bool) or not isinstance(dur, (int, float)):
                ctx.case("M06.RECOVERY_OBJECTIVE_MISSED", S.inconclusive, "duración numérica", f"{cid}: `duration_s` no es numérica ({dur!r}); no se compara con el RTO", P, ev, reason="formato inválido del caso aportado", key=cid)
            else:
                ctx.case("M06.RECOVERY_OBJECTIVE_MISSED", S.failed if dur > rto else S.passed, f"duración <= {rto}s",
                         f"{cid}: duración {label} {dur}s {'>' if dur > rto else '<='} {rto}s {'(medida por el verificador)' if live else '(el verificador no midió este ensayo)'}{claim}", P, ev, key=cid)
            rpo = pol.get("rpo_s")
            if rpo is not None:
                pt = o.get("recovery_point_age_s")
                if pt is None:
                    ctx.case("M06.RECOVERY_OBJECTIVE_MISSED", S.inconclusive, "RPO y antigüedad del punto de recuperación", f"{cid}: la política fija rpo_s pero falta `recovery_point_age_s`",
                             P, ev, reason="sin observación", key=f"{cid}-rpo")
                else:
                    ctx.case("M06.RECOVERY_OBJECTIVE_MISSED", S.failed if pt > rpo else S.passed, f"punto de recuperación <= {rpo}s",
                             f"{cid}: punto de recuperación de hace {pt}s {'>' if pt > rpo else '<='} RPO {rpo}s", P, ev, key=f"{cid}-rpo")
        elif kind != "loss_simulation":  # lo evalúa `_extra`
            ctx.limit(f"caso {cid} con kind desconocido ignorado")

    @staticmethod
    def _age_days(completed, reported):
        from datetime import date

        try:
            return (date.fromisoformat(str(reported)[:10]) - date.fromisoformat(str(completed)[:10])).days
        except (TypeError, ValueError):
            return None

    def _native(self, ctx: Ctx) -> None:
        obs = [o for o in read_native(ctx.repo_files()) if o.kind == "backup"]
        if not obs:
            return
        ctx.limit(NATIVE_LIMIT)
        allowed = ctx.ref.get("device_backup_allowed")
        if allowed is None:
            ctx.case("M06.DEVICE_BACKUP_ENABLED", S.inconclusive, "perfil de backup de dispositivo", "sin device_backup_allowed en la referencia", reason="sin baseline")
            return
        for o in obs:
            enabled = o.value not in ("false",)
            ctx.case("M06.DEVICE_BACKUP_ENABLED", S.failed if enabled and not allowed else S.passed, "respaldo de dispositivo según perfil",
                     f"allowBackup={o.value} en {o.locator}", evidence_ids=[o.locator], native=o)

    def _extra(self, ctx: Ctx) -> None:
        cases, problem = ctx.envelope("backup-cases.json")
        ev = [ctx.evidence_id("backup-cases.json")]
        for c in cases or []:
            if c.get("kind") == "loss_simulation":
                ctx.guard("M06.RECOVERY_DIFF", str(c.get("case_id")), self._loss, ctx, c, ev, origin=O.provided_report, evidence_ids=ev)

    @staticmethod
    def _loss(ctx: Ctx, c: dict, ev: list) -> None:
        o, cid = c.get("observations", {}), str(c.get("case_id"))
        if absent(o, "evidence_preserved", "recovery_diff"):
            ctx.case("M06.RECOVERY_DIFF", S.inconclusive, "evidencia preservada y diferencia 0 frente a baseline",
                     f"{cid}: faltan `evidence_preserved` o `recovery_diff`; sin observarlos no se concluye", O.provided_report, ev, reason="sin observación", key=cid)
            return
        bad = (not o.get("evidence_preserved")) or int(o["recovery_diff"]) > 0
        ctx.case("M06.RECOVERY_DIFF", S.failed if bad else S.passed, "evidencia preservada y diferencia 0 frente a baseline",
                 f"{cid}: evidencia preservada={o.get('evidence_preserved')}, diferencia={o.get('recovery_diff')}", O.provided_report, ev, key=cid)


register(M06())
