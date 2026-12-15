"""Escenarios de validación de M06 (respaldos y restauración, SPEC §15)."""
from probe_live import restore
from framework import Requirement, Scenario, ev_cases

CHECK = "M06"
TITLE = "M06: respaldos y restauración"
SPEC_SECTION = "§15"
TOOL = "validate_backups_restore"

POLICY = {"allowed_principals": ["backup-svc"], "encrypted_required": True, "retention_days_max": 30, "rto_s": 3600}

JOB = {"case_id": "j", "kind": "backup_job", "observations": {"status": "success", "completed_at": "2026-10-01T02:00:00Z"}}
ACCESS = {"case_id": "a", "kind": "backup_access", "observations": {"principals": ["backup-svc"]}}
POL = {"case_id": "p", "kind": "backup_policy", "observations": {"encrypted": True, "retention_days": 14}}
RESTORE = {"case_id": "r", "kind": "restore_test", "observations": {"deleted_markers_served": [], "suppressions_applied_before_open": True, "duration_s": 600, "duration_origin": "reported"}}
GOOD = [JOB, ACCESS, POL, RESTORE]


def obs(case, **o):
    c = dict(case)
    c["observations"] = {**case["observations"], **o}
    return c


def drop(case, *keys):
    c = dict(case)
    c["observations"] = {k: v for k, v in case["observations"].items() if k not in keys}
    return c


def ev(cases, **kw):
    return {"backup-cases.json": ev_cases("M06", cases, **kw)}


def ref(**policy):
    return {"policy": {**POLICY, **policy}}


def manifest(allow_backup):
    attr = "" if allow_backup is None else f' android:allowBackup="{allow_backup}"'
    return {"android/AndroidManifest.xml": f'<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application{attr}/></manifest>'}


REQUIREMENTS = [
    Requirement("R1", "§15 ¶2", "Comparar la configuración de copias con la baseline (cifrado/KMS, retención, permisos).", ("M06.BACKUP_POLICY_MISMATCH", "M06.EXCESSIVE_BACKUP_ACCESS")),
    Requirement("R2", "§15 ¶2", "Comprobar alcance, fecha, versión y resultados de los reportes de jobs.", ("M06.BACKUP_JOB_FAILED",)),
    Requirement("R3", "§15 ¶2", "Verificar recuperación, acceso y aplicación de supresiones/bloqueos posteriores antes de abrir el entorno restaurado.", ("M06.DELETED_DATA_RESTORED", "M06.RECOVERY_DIFF")),
    Requirement("R4", "§15 ¶3", "Cumplir RPO/RTO aportados; medir con reloj monotónico solo si el verificador ejecutó el ensayo, si no etiquetar como reportada.", ("M06.RECOVERY_OBJECTIVE_MISSED",)),
    Requirement("R5", "§15 ¶2", "En ensayo autorizado, invocar solo un procedimiento de restauración de prueba existente en namespace aislado.", ()),
    Requirement("R6", "§15 ¶4", "Sin mecanismo de ensayo o reporte suficiente: `inconclusive` o `unsupported`, nunca aprobado por detectar archivos de respaldo.", ()),
    Requirement("R7", "§23 (móvil/desktop)", "Respaldo de dispositivo según el perfil (manifiestos nativos).", ("M06.DEVICE_BACKUP_ENABLED",)),
]

EVIDENCE = [
    ("`backup-cases.json` (`evidence-cases/1`; kinds `backup_job`, `backup_access`, `backup_policy`, `restore_test`, `loss_simulation`)", "Operador (ejecuta y reporta)", "R1–R4", "Ausente: las 5 reglas base quedan `not_executed`", "M06-V25"),
    ("`reference.M06.policy` (`allowed_principals`, `encrypted_required`, `retention_days_max`, `rto_s`)", "Operador", "R1, R4", "Sin cada baseline, el caso correspondiente es `inconclusive`", "M06-V13"),
    ("`reference.M06.device_backup_allowed`", "Operador", "R7", "Sin ella, `DEVICE_BACKUP_ENABLED` `inconclusive`", "M06-V23"),
    ("Manifiestos Android/iOS del repositorio", "Repositorio examinado", "R7", "Solo `allowBackup`; sin conector de dispositivo", "M06-V21"),
]

NOTES = [
    "`restore-test` está registrada (2026-10-26): ejecuta un procedimiento de restauración de prueba fijado por el operador en `runners_dir` (sin shell, entorno mínimo) y mide la duración con reloj monotónico (M06-V31 a V36); sin él, la restauración la reporta el operador (`provided_report`).",
    "`M06.RECOVERY_DIFF` y `M06.DEVICE_BACKUP_ENABLED` no están entre las cinco reglas del SPEC §15.",
]

SCENARIOS = [
    Scenario("M06-V01", "Cuatro casos correctos (job, acceso, política, restauración)", "correcto", "R1",
             "pass con la medición etiquetada como reportada.",
             evidence=ev(GOOD), reference=ref(),
             expect_result="pass", expect_cases=(("M06.BACKUP_JOB_FAILED", "passed"), ("M06.RECOVERY_OBJECTIVE_MISSED", "passed"))),
    Scenario("M06-V02", "Job de respaldo fallido", "defectuoso", "R2",
             "fail en M06.BACKUP_JOB_FAILED.",
             evidence=ev([obs(JOB, status="failed")] + GOOD[1:]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.BACKUP_JOB_FAILED", "failed"),)),
    Scenario("M06-V03", "Principal no aprobado accede a las copias", "defectuoso", "R1",
             "fail en M06.EXCESSIVE_BACKUP_ACCESS.",
             evidence=ev([JOB, obs(ACCESS, principals=["backup-svc", "dev"]), POL, RESTORE]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.EXCESSIVE_BACKUP_ACCESS", "failed"),)),
    Scenario("M06-V04", "Copias sin cifrar y con retención por encima del máximo", "defectuoso", "R1",
             "fail en M06.BACKUP_POLICY_MISMATCH.",
             evidence=ev([JOB, ACCESS, obs(POL, encrypted=False, retention_days=90), RESTORE]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.BACKUP_POLICY_MISMATCH", "failed"),)),
    Scenario("M06-V05", "La restauración sirve datos suprimidos", "defectuoso", "R3",
             "fail en M06.DELETED_DATA_RESTORED, sin reproducir los marcadores.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, deleted_markers_served=["m-0001"])]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.DELETED_DATA_RESTORED", "failed"),), showcase=True,
             expect_controls=(("C06", "fail"),)),
    Scenario("M06-V06", "Restauración que excede el RTO (duración reportada)", "defectuoso", "R4",
             "fail en M06.RECOVERY_OBJECTIVE_MISSED; el texto declara que el verificador no midió.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, duration_s=9000)]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "failed"),)),
    Scenario("M06-V07", "Duración exactamente igual al RTO", "límite", "R4",
             "pass: el objetivo se cumple con `<=`.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, duration_s=3600)]), reference=ref(),
             expect_result="pass", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "passed"),)),
    Scenario("M06-V08", "El informe declara `duration_origin: measured`", "límite", "R4",
             "Si solo se aportó un informe, la medición se etiqueta como reportada, aunque el archivo diga 'medida'.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, duration_origin="measured")]), reference=ref(),
             expect_result="pass", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "passed"),)),
    Scenario("M06-V09", "RTO objetivo no aportado en la referencia", "ausente", "R4",
             "inconclusive: sin objetivo no hay veredicto.",
             evidence=ev(GOOD), reference={"policy": {k: v for k, v in POLICY.items() if k != "rto_s"}},
             expect_result="inconclusive", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "inconclusive"),)),
    Scenario("M06-V10", "Objetivo RPO aportado y superado", "defectuoso", "R4",
             "fail: el punto de recuperación es más antiguo que el RPO aportado.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, recovery_point_age_s=86400)]), reference=ref(rpo_s=3600),
             expect_result="fail", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "failed"),)),
    # ---------------- observaciones omitidas ----------------
    Scenario("M06-V11", "Restauración sin la lista `deleted_markers_served`", "ausente", "R3",
             "Una observación omitida no puede contar como 'ningún marcador servido': inconclusive.",
             evidence=ev([JOB, ACCESS, POL, drop(RESTORE, "deleted_markers_served")]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.DELETED_DATA_RESTORED", "inconclusive"),)),
    Scenario("M06-V12", "Restauración sin duración", "ausente", "R4",
             "inconclusive: falta la duración.",
             evidence=ev([JOB, ACCESS, POL, drop(RESTORE, "duration_s")]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "inconclusive"),)),
    Scenario("M06-V13", "Sin lista de principales aprobados ni baseline de política", "ausente", "R1",
             "inconclusive: las baselines las aporta el operador.",
             evidence=ev(GOOD), reference={"policy": {"rto_s": 3600}},
             expect_result="inconclusive", expect_cases=(("M06.EXCESSIVE_BACKUP_ACCESS", "inconclusive"), ("M06.BACKUP_POLICY_MISMATCH", "inconclusive"))),
    Scenario("M06-V14", "Política con retención no informada", "límite", "R1",
             "Una retención ausente se trata como infinita y falla (criterio conservador).",
             evidence=ev([JOB, ACCESS, drop(POL, "retention_days"), RESTORE]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.BACKUP_POLICY_MISMATCH", "failed"),)),
    Scenario("M06-V15", "Cifrado/KMS: clave distinta de la exigida", "defectuoso", "R1",
             "La baseline cubre cifrado/KMS: una clave de otro ámbito se detecta.",
             evidence=ev([JOB, ACCESS, obs(POL, kms_key="shared-dev-key"), RESTORE]), reference=ref(kms_key_required="prod-backup-key"),
             expect_result="fail", expect_cases=(("M06.BACKUP_POLICY_MISMATCH", "failed"),)),
    # ---------------- R2: fecha, alcance, versión ----------------
    Scenario("M06-V16", "Job exitoso con fecha de hace años", "defectuoso", "R2",
             "Comprobar fecha del reporte: un job exitoso de 2019 no acredita el respaldo vigente.",
             evidence=ev([obs(JOB, completed_at="2019-01-01T00:00:00Z", reported_at="2026-10-20T00:00:00Z")] + GOOD[1:]), reference=ref(max_job_age_days=7),
             expect_result="fail", expect_cases=(("M06.BACKUP_JOB_FAILED", "failed"),)),
    Scenario("M06-V17", "Job sin campo `status`", "límite", "R2",
             "Un job sin estado no puede aprobarse.",
             evidence=ev([drop(JOB, "status")] + GOOD[1:]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.BACKUP_JOB_FAILED", "failed"),)),
    # ---------------- RECOVERY_DIFF ----------------
    Scenario("M06-V18", "Pérdida simulada: la evidencia no se preservó", "defectuoso", "R3",
             "fail en M06.RECOVERY_DIFF.",
             evidence=ev(GOOD + [{"case_id": "l", "kind": "loss_simulation", "observations": {"evidence_preserved": False, "recovery_diff": 3}}]), reference=ref(),
             expect_result="fail", expect_cases=(("M06.RECOVERY_DIFF", "failed"),)),
    Scenario("M06-V19", "Pérdida simulada sin la diferencia de recuperación", "ausente", "R3",
             "Sin `recovery_diff` no puede afirmarse diferencia 0: inconclusive.",
             evidence=ev(GOOD + [{"case_id": "l", "kind": "loss_simulation", "observations": {"evidence_preserved": True}}]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.RECOVERY_DIFF", "inconclusive"),)),
    Scenario("M06-V20", "Restauración con las supresiones aplicadas después de abrir el entorno", "defectuoso", "R3",
             "Verificar la aplicación de supresiones/bloqueos antes de abrir el entorno restaurado.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, suppressions_applied_before_open=False)]), reference=ref(require_suppression_before_open=True),
             expect_result="fail", expect_cases=(("M06.DELETED_DATA_RESTORED", "failed"),)),
    # ---------------- R7 móvil ----------------
    Scenario("M06-V21", "Android con `allowBackup=true` y perfil que no lo permite", "defectuoso", "R7",
             "fail en M06.DEVICE_BACKUP_ENABLED, con límite de que no hay conector de dispositivo.",
             code=manifest("true"), evidence=ev(GOOD), reference={**ref(), "device_backup_allowed": False},
             expect_result="fail", expect_cases=(("M06.DEVICE_BACKUP_ENABLED", "failed"),), expect_limits=("no hay conector de dispositivo",)),
    Scenario("M06-V22", "Android con `allowBackup=false`", "correcto", "R7",
             "pass en M06.DEVICE_BACKUP_ENABLED.",
             code=manifest("false"), evidence=ev(GOOD), reference={**ref(), "device_backup_allowed": False},
             expect_result="pass", expect_cases=(("M06.DEVICE_BACKUP_ENABLED", "passed"),)),
    Scenario("M06-V23", "Manifiesto sin perfil `device_backup_allowed`", "ausente", "R7",
             "inconclusive: el perfil lo fija el operador.",
             code=manifest("true"), evidence=ev(GOOD), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.DEVICE_BACKUP_ENABLED", "inconclusive"),)),
    Scenario("M06-V24", "Android sin el atributo `allowBackup` (valor por defecto del sistema)", "límite", "R7",
             "El valor por defecto de Android es respaldo habilitado: un atributo ausente se evalúa como habilitado.",
             code=manifest(None), evidence=ev(GOOD), reference={**ref(), "device_backup_allowed": False},
             expect_result="fail", expect_cases=(("M06.DEVICE_BACKUP_ENABLED", "failed"),)),
    # ---------------- R6: ausencias ----------------
    Scenario("M06-V25", "Sin `backup-cases.json`", "ausente", "R6",
             "Cero casos nunca aprueba.",
             reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.BACKUP_JOB_FAILED", "not_executed"),), expect_no=(("M06.BACKUP_JOB_FAILED", "passed"),)),
    Scenario("M06-V26", "Evidencia de otra revisión", "ausente", "R6",
             "inconclusive: no se hereda.",
             evidence=ev(GOOD, revision="otra"), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.BACKUP_JOB_FAILED", "inconclusive"),)),
    Scenario("M06-V27", "Caso con `kind` desconocido", "límite", "R6",
             "Se ignora y se declara.",
             evidence=ev(GOOD + [{"case_id": "z", "kind": "inventado", "observations": {}}]), reference=ref(),
             expect_result="pass", expect_limits=("kind desconocido",)),
    Scenario("M06-V28", "Plantillas sin completar", "ausente", "R6",
             "Las plantillas se descartan; nunca `pass`.",
             evidence=ev([{**c, "template": True} for c in GOOD]), reference=ref(),
             expect_result="inconclusive", expect_no=(("M06.BACKUP_JOB_FAILED", "passed"),)),
    Scenario("M06-V29", "Duración no numérica en el informe", "ausente", "R6",
             "Un campo mal formado produce un caso sin conclusión y no aborta el check.",
             evidence=ev([JOB, ACCESS, POL, obs(RESTORE, duration_s="10 minutos")]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.RECOVERY_OBJECTIVE_MISSED", "inconclusive"), ("M06.BACKUP_JOB_FAILED", "passed")),
             expect_no=(("M06.RECOVERY_OBJECTIVE_MISSED", "not_executed"),)),
    # ---------------- R5: ensayo ----------------
    Scenario("M06-V30", "Modo isolated_test sin procedimiento de restauración declarado", "límite", "R5",
             "Invocar un procedimiento de restauración de prueba existente en namespace aislado; si no hay runner declarado, lo declara y no cierra.",
             evidence=ev(GOOD), reference=ref(), active_tests=True,
             expect_result="inconclusive", expect_cases=(("M06.DELETED_DATA_RESTORED", "not_executed"), ("M06.DELETED_DATA_RESTORED", "passed"))),
    # ---------------- sonda restore-test: procedimiento de restauración de prueba fijado por el operador ----------------
    Scenario("M06-V31", "Sonda real: restauración de prueba correcta, medida por el verificador", "correcto", "R5",
             "pass con origen `executed_by_verifier`: el verificador invocó el procedimiento fijado (sin shell), midió la duración con reloj monotónico y leyó las observaciones.",
             active_tests=True, evidence=ev([JOB, ACCESS, POL]), reference=ref(require_suppression_before_open=True, rpo_s=3600), live=restore(),
             live_note="Script de prueba en `runners_dir` que imprime `{deleted_markers_served: [], recovery_point_age_s: 120, suppressions_applied_before_open: true}`.",
             expect_result="pass", expect_origins=(("M06.DELETED_DATA_RESTORED", "executed_by_verifier"), ("M06.RECOVERY_OBJECTIVE_MISSED", "executed_by_verifier")),
             expect_limits=("duración medida con reloj monotónico",)),
    Scenario("M06-V32", "Sonda real: la restauración sirve un marcador suprimido", "defectuoso", "R3",
             "fail en M06.DELETED_DATA_RESTORED.",
             active_tests=True, evidence=ev([JOB, ACCESS, POL]), reference=ref(require_suppression_before_open=True), live=restore(markers=["m-0001"]),
             expect_result="fail", expect_cases=(("M06.DELETED_DATA_RESTORED", "failed"),)),
    Scenario("M06-V33", "Sonda real: las supresiones se aplican después de abrir el entorno", "defectuoso", "R3",
             "fail: el orden restauración → supresión → apertura no se respeta.",
             active_tests=True, evidence=ev([JOB, ACCESS, POL]), reference=ref(require_suppression_before_open=True), live=restore(order=False),
             expect_result="fail", expect_cases=(("M06.DELETED_DATA_RESTORED", "failed"),)),
    Scenario("M06-V34", "Sonda real: el procedimiento termina con error", "ausente", "R6",
             "inconclusive: salida inválida o código distinto de 0; no se aprueba.",
             active_tests=True, evidence=ev([JOB, ACCESS, POL]), reference=ref(), live=restore(exit_code=3),
             expect_result="inconclusive", expect_cases=(("M06.DELETED_DATA_RESTORED", "inconclusive"),), expect_no=(("M06.DELETED_DATA_RESTORED", "passed"),)),
    Scenario("M06-V35", "Sonda real: el procedimiento no es ejecutable", "ausente", "R6",
             "inconclusive (sin acceso al procedimiento): no se ejecuta nada que el operador no haya fijado como ejecutable.",
             active_tests=True, evidence=ev([JOB, ACCESS, POL]), reference=ref(), live=restore(mode=0o644),
             expect_result="inconclusive", expect_cases=(("M06.DELETED_DATA_RESTORED", "inconclusive"),)),
    Scenario("M06-V36", "Sonda real: el perfil no define `runners_dir`", "ausente", "R5",
             "inconclusive: sin directorio de procedimientos fijados por el operador no se ejecuta nada.",
             active_tests=True, evidence=ev([JOB, ACCESS, POL]), reference=ref(), live=restore(with_dir=False),
             expect_result="inconclusive", expect_cases=(("M06.DELETED_DATA_RESTORED", "inconclusive"),)),
    # ---------------- pares por regla: casos favorables (R1, R3) ----------------
    Scenario("M06-V37", "Acceso y política de copias conformes a la baseline (incluida la clave KMS)", "correcto", "R1",
             "pass en M06.EXCESSIVE_BACKUP_ACCESS y M06.BACKUP_POLICY_MISMATCH.",
             evidence=ev([JOB, ACCESS, obs(POL, kms_key="prod-backup-key"), RESTORE]), reference=ref(kms_key_required="prod-backup-key"),
             expect_result="pass", expect_cases=(("M06.EXCESSIVE_BACKUP_ACCESS", "passed"), ("M06.BACKUP_POLICY_MISMATCH", "passed")),
             expect_no=(("M06.EXCESSIVE_BACKUP_ACCESS", "failed"), ("M06.BACKUP_POLICY_MISMATCH", "failed"))),
    Scenario("M06-V38", "Pérdida simulada: evidencia preservada y diferencia 0", "correcto", "R3",
             "pass en M06.RECOVERY_DIFF.",
             evidence=ev(GOOD + [{"case_id": "l", "kind": "loss_simulation", "observations": {"evidence_preserved": True, "recovery_diff": 0}}]), reference=ref(),
             expect_result="pass", expect_cases=(("M06.RECOVERY_DIFF", "passed"),)),
    # ---------------- cierre v1.0 (fase 1): observaciones omitidas no cuentan como favorables ni como defecto ----------------
    Scenario("M06-V39", "Caso de acceso a copias sin la lista `principals`", "ausente", "R1",
             "inconclusive: sin observar quién accede a las copias no puede afirmarse que sólo acceden los principales aprobados.",
             evidence=ev([JOB, drop(ACCESS, "principals"), POL, RESTORE]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.EXCESSIVE_BACKUP_ACCESS", "inconclusive"), ("M06.BACKUP_JOB_FAILED", "passed")),
             expect_no=(("M06.EXCESSIVE_BACKUP_ACCESS", "passed"), ("M06.EXCESSIVE_BACKUP_ACCESS", "failed"))),
    Scenario("M06-V40", "Política de copias sin observar el cifrado", "ausente", "R1",
             "inconclusive: un cifrado no informado no es un valor distinto de la baseline ni un cifrado conforme.",
             evidence=ev([JOB, ACCESS, drop(POL, "encrypted"), RESTORE]), reference=ref(),
             expect_result="inconclusive", expect_cases=(("M06.BACKUP_POLICY_MISMATCH", "inconclusive"), ("M06.EXCESSIVE_BACKUP_ACCESS", "passed")),
             expect_no=(("M06.BACKUP_POLICY_MISMATCH", "passed"), ("M06.BACKUP_POLICY_MISMATCH", "failed"))),
]
