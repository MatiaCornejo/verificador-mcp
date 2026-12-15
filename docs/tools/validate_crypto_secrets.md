# validate_crypto_secrets (M11)

Estado: **implementado** · método A+S

## Llamada
`target_id`, `scope_id`, `reference_set_id` (+ `evidence_set_id?`, `mode=inspect|isolated_test`, `test_profile_id?`). Campos extra => error.

## Entradas
- Referencia (`<reference_root>/<reference_set_id>.json`): `M11.endpoints`, `M11.tls_baseline{min_version}`, `M11.ca_bundle`
- Evidencia (`<evidence_input_root>/<evidence_set_id>/`): `crypto-cases.json` → `key_rotation`, `decrypt_permission`, `tamper`, `tls_report`, `credential_revocation`, `env_separation`, `data_store`; secretos del repositorio
- Formato de casos aportados: ver [../EVIDENCIA.md](../EVIDENCIA.md)

## Reglas
| Regla | Criterio | Sonda |
| --- | --- | --- |
| `M11.AT_REST_ENCRYPTION_NOT_EVIDENCED` | Todo almacén con datos clasificados declara cifrado o seudonimización en reposo con evidencia. *(condicional)* | — |
| `M11.TLS_BASELINE_FAILED` | La versión TLS negociada cumple la baseline. | `tls-handshake` (registrada) |
| `M11.CERTIFICATE_INVALID` | El certificado y el nombre se validan correctamente. | `tls-handshake` (registrada) |
| `M11.EMBEDDED_SECRET` | No hay secretos embebidos en el repositorio. | — |
| `M11.DECRYPTION_PERMISSION_EXCESSIVE` | Una identidad sin permiso no descifra. | `crypto-probe` (registrada) |
| `M11.KEY_ROTATION_FAILED` | La rotación conserva el acceso a datos nuevos y anteriores. | `crypto-probe` (registrada) |
| `M11.CIPHERTEXT_TAMPER_ACCEPTED` | Un texto cifrado alterado se rechaza. | `crypto-probe` (registrada) |
| `M11.CLEARTEXT_OR_INSECURE_CLIENT` | El cliente no admite tráfico en claro ni desactiva protecciones. *(condicional)* | — |
| `M11.REVOKED_CREDENTIAL_VALID` | Una credencial revocada deja de ser válida. *(condicional)* | — |
| `M11.ENVIRONMENT_CREDENTIALS_SHARED` | Los entornos usan credenciales distintas y los de prueba no comparten las de producción. *(condicional)* | — |

## Límites
Nunca `verify=False`; rechaza metadata/link-local. La evidencia aportada de rotación, descifrado o alteración debe indicar su origen.
`legal_conclusion` siempre `not_determined`; `human_review_status` separado de `technical_result`.
