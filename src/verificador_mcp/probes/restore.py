"""Sonda `restore-test` (M06, SPEC §15 y §23): invoca un procedimiento de restauración de PRUEBA ya existente que fija el operador.

El ejecutable vive en `runners_dir` del perfil (solo su nombre; sin rutas, sin shell); los argumentos son una lista fija de la referencia
(`reference.M06.restore_runner`). Se ejecuta con un entorno mínimo y un tiempo límite, y su salida debe ser un JSON con las observaciones
(`deleted_markers_served`, `recovery_point_age_s`, `suppressions_applied_before_open`). La duración la mide el verificador con reloj monotónico
(`duration_origin = measured`); el cliente nunca pasa un comando.
"""
from __future__ import annotations

import json
import os
import subprocess
from ..runtime import bounded_process
import time
from pathlib import Path

from ..config import ScopeError, resolve_in_scope
from .registry import HttpProbe

MAX_OUT = 64 * 1024
OBSERVED = ("deleted_markers_served", "recovery_point_age_s", "suppressions_applied_before_open")


def run_restore(ctx, probe: HttpProbe) -> int:
    from ..contracts import CaseStatus as S, EvidenceOrigin as O

    cfg = ctx.ref.get("restore_runner")
    if not cfg:
        return 0
    rule_ids = ("M06.DELETED_DATA_RESTORED", "M06.RECOVERY_OBJECTIVE_MISSED")

    def inconclusive(why: str, access: bool) -> int:
        for rid in rule_ids:
            ctx.case(rid, S.inconclusive, "restauración de prueba ejecutada", why, O.executed_by_verifier, [f"probe:{probe.probe_id}"],
                     reason=("sin acceso al procedimiento de restauración: " if access else "formato inválido de la sonda: ") + why, key=f"live:{probe.probe_id}:restore")
        return 1

    runners = ctx.profile.runners_dir
    exe_name, args = cfg.get("executable"), cfg.get("args", [])
    if runners is None:
        return inconclusive("el perfil no define runners_dir", True)
    if not isinstance(exe_name, str) or "/" in exe_name or exe_name.startswith(".") or not isinstance(args, list) or not all(isinstance(a, str) and len(a) < 256 for a in args) or len(args) > 16:
        return inconclusive("restore_runner mal declarado (executable = nombre simple; args = lista de textos)", False)
    if [exe_name, *args] not in ctx.profile.restore_permissions.get(ctx.request.test_profile_id, []):
        return inconclusive("procedimiento o argumentos sin permiso", True)
    try:
        exe = resolve_in_scope(Path(runners), exe_name)
    except ScopeError as e:
        return inconclusive(str(e), False)
    if not exe.is_file() or not os.access(exe, os.X_OK):
        return inconclusive(f"{exe_name} no existe o no es ejecutable en runners_dir", True)
    timeout = float(min(cfg.get("timeout_s", ctx.profile.probe_timeout_s), ctx.profile.probe_timeout_s))
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    t0 = time.monotonic()
    try:
        proc = bounded_process([str(exe), *args], timeout, str(runners), env, MAX_OUT)
    except OverflowError:
        return inconclusive("salida de restauración demasiado grande", True)
    except subprocess.TimeoutExpired:
        return inconclusive(f"la restauración superó el tiempo límite de {timeout:.0f} s", True)
    except OSError as e:
        return inconclusive(f"no se pudo ejecutar el procedimiento: {e}", True)
    duration = round(time.monotonic() - t0, 3)
    try:
        out = json.loads(proc.stdout[:MAX_OUT].decode("utf-8", "ignore"))
        if proc.returncode != 0 or not isinstance(out, dict):
            raise ValueError
    except ValueError:
        return inconclusive(f"salida inválida o código {proc.returncode}: se espera un JSON con {', '.join(OBSERVED)}", True)
    obs = {k: out[k] for k in OBSERVED if k in out}
    obs.update(duration_s=duration, duration_origin="measured")
    ctx.live_cases.setdefault(probe.file, []).append({"case_id": f"live:{probe.probe_id}:restore", "kind": "restore_test", "surface": "api", "observations": obs})
    ctx.live_keys[f"live:{probe.probe_id}:restore"] = probe.probe_id
    ctx.store_artifact(f"probe:{probe.probe_id}", f"{probe.probe_id}-run.json", json.dumps({"executable": exe_name, "argument_count": len(args), "returncode": proc.returncode, "duration_s": duration}, ensure_ascii=False).encode("utf-8"), "probe-trace")
    ctx.limit(f"Sonda {probe.probe_id}: procedimiento fijado por el operador ({exe_name}) ejecutado sin shell con entorno mínimo; duración medida con reloj monotónico ({duration} s).")
    return 1
