# validate_authorization (M05)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M05.field_allowlist`, `M05.privacy_defaults`, `M05.age_rule`, `M05.special_profiles`, `M05.matrix`, `M05.privileged_roles`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `authz-cases.json` → `cross_subject`, `cross_tenant`, `insufficient_role`, `field_overexposure`, `mass_assignment`, `purpose_bypass`, `stale_authorization`, `positive_control`, `defaults`, `special_profile`, `biometric`, `age_boundary`, `mfa_config`; OpenAPI del repositorio
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M05.CROSS_SUBJECT_ACCESS` | El titular A no accede ni modifica recursos del titular B. | `authz-probe` (registrada) |
| `M05.CROSS_TENANT_ACCESS` | El actor del tenant A no accede al recurso del tenant B. | `authz-probe` (registrada) |
| `M05.FIELD_OVEREXPOSURE` | La respuesta sólo contiene campos permitidos. | `authz-probe` (registrada) |
| `M05.MASS_ASSIGNMENT` | Campos extra enviados no se persisten ni se devuelven. | `authz-probe` (registrada) |
| `M05.PURPOSE_BYPASS` | Una finalidad no permitida se deniega sin efectos. | `authz-probe` (registrada) |
| `M05.STALE_AUTHORIZATION` | Sesión/permisos revocados dejan de funcionar. | `authz-probe` (registrada) |
| `M05.POSITIVE_CONTROL` | La operación permitida del titular legítimo funciona (un sistema que deniega todo no aprueba). | `authz-probe` (registrada) |
| `M05.INSUFFICIENT_ROLE_ACCESS` | Un rol sin permiso para la operación no la ejecuta ni produce efectos. *(condicional)* | `authz-probe` (registrada) |
| `M05.MATRIX_NOT_COVERED` | Los casos aportados cubren cada combinación actor/acción/recurso/campo/tenant/finalidad de la matriz del operador. *(condicional)* | — |
| `M05.NO_SECURITY_DECLARED` | Toda operación OpenAPI o ruta de código declara requisitos de seguridad. *(condicional)* | — |
| `M05.DEFAULTS_PERMISSIVE` | Los valores iniciales efectivos coinciden con el perfil aprobado. *(condicional)* | — |
| `M05.SPECIAL_PROFILE_INHERITED` | Un perfil especial ausente no hereda las condiciones del perfil privado. *(condicional)* | — |
| `M05.BIOMETRIC_CONTROL_FAILED` | La biometría tiene alternativa funcional tras el rechazo y la plantilla biométrica no se expone. *(condicional)* | — |
| `M05.AGE_RULE_VIOLATED` | El acceso en los límites de edad coincide con la regla aprobada aportada. *(condicional)* | — |
| `M05.PRIVILEGED_MFA_NOT_EVIDENCED` | Todo rol privilegiado declarado por el operador tiene MFA exigido según la configuración aportada. *(condicional)* | — |
| `M05.NO_ROW_LEVEL_SECURITY` | Toda tabla con datos personales tiene restricción por fila reconocida en su dialecto. *(condicional)* | — |
| `M05.PERMISSIVE_POLICY` | Ninguna política de acceso por fila es trivialmente verdadera. *(condicional)* | — |
| `M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE` | Ningún rol no autenticado recibe privilegios sobre tablas con datos personales. *(condicional)* | — |
| `M05.PUBLIC_OBJECT_STORAGE` | Ningún almacenamiento de objetos declarado como público contiene datos personales. *(condicional)* | — |

## Límites
Un 403 sin observación de efectos es `inconclusive`; con efectos es fallo. Una API probada no acredita workers. Sin umbral de edad aportado => `review_required`.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
