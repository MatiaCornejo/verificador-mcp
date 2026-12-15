# validate_backups_restore (M06)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M06.policy{allowed_principals,encrypted_required,retention_days_max,rto_s,rpo_s,kms_key_required,max_job_age_days,require_suppression_before_open}`, `M06.device_backup_allowed`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `backup-cases.json` → `backup_job`, `backup_access`, `backup_policy`, `restore_test`, `loss_simulation`; manifiestos nativos
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M06.BACKUP_JOB_FAILED` | Los jobs de respaldo del alcance terminan con éxito. | — |
| `M06.EXCESSIVE_BACKUP_ACCESS` | Sólo los principales aprobados acceden a las copias. | — |
| `M06.BACKUP_POLICY_MISMATCH` | La configuración de copias coincide con la baseline. | — |
| `M06.DELETED_DATA_RESTORED` | Una restauración no sirve datos suprimidos/bloqueados. | `restore-test` (registrada) |
| `M06.RECOVERY_OBJECTIVE_MISSED` | La restauración cumple el RTO aportado. | `restore-test` (registrada) |
| `M06.DEVICE_BACKUP_ENABLED` | El respaldo de dispositivo respeta las exclusiones del perfil. *(condicional)* | — |
| `M06.RECOVERY_DIFF` | Tras pérdida/alteración simulada se conserva evidencia y la recuperación coincide con la baseline. *(condicional)* | — |

## Límites
Duración de restauración `reportada` no es `medida`. Sin baseline => `inconclusive`.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
