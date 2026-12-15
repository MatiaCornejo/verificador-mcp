# Registro de cambios

## 1.0 · candidata (15 de diciembre de 2026)

Primera versión del producto, validada en Linux con Docker. La release aún no se ha generado y requiere autorización expresa.

### Integridad de resultados
- **Ausencia de observación:** once casos devuelven `inconclusive` en vez de `passed` cuando falta la observación necesaria.
  - M02: sink JSONL ilegible
  - M05: `BIOMETRIC_CONTROL_FAILED`, `SPECIAL_PROFILE_INHERITED`
  - M06: `EXCESSIVE_BACKUP_ACCESS`
  - M08: `NOTICE_VERSION_MISMATCH`, `CONSENT_EVENT_FIELDS`
  - M09: `DEFERRED_RESTRICTION`, `FALSE_COMPLETION`
  - M10: `CONFIG_ACTIVE_AFTER_EXIT`
  - M11: `REVOKED_CREDENTIAL_VALID`
  - M12: `applicability_required_fields` vacío
- **Actor sin lista de roles autorizados:** `M07.DEADLINE_CAUSE_ACTOR_MISSING` devuelve `review_required`.
- **Defecto observado:** si una regla observa un defecto, el resultado es `failed` aunque falte otra observación.

### Estados por regla
- `M01.FIELD_REMOVED` y `M01.FIELD_TYPE_CHANGED` emiten `passed` cuando el inventario coincide.
- `M05.MATRIX_NOT_COVERED` emite `review_required` ante una combinación sin caso. Es una excepción registrada al SPEC §8.3.
- `M12.BUILD_TOOL_METADATA_MISSING` emite `review_required` cuando el informe existe pero no trae metadatos.
- `M02.SINK_UNAVAILABLE` se declara como regla de cobertura en el manifiesto.

### Declaraciones
- Cinco reglas cuya sonda no produce su `kind` se evalúan sobre evidencia aportada: `M07.RECTIFICATION_OVERWRITTEN`, `M07.PORTABILITY_INCOMPLETE`, `M08.GEOLOCATION_EXCEEDS_PURPOSE`, `M09.DEFERRED_RESTRICTION` y `M10.REDIRECT_TO_FOREIGN_DESTINATION`.
- El manifiesto completa los campos del SPEC §38.2 en checks, controles, puntos y superficies, e indica el motivo de cada campo vacío.
- El catálogo y el SPEC §40 incluyen M03 en C12.

### Versiones de detector
- 1.1.0: M01, M07, M10 y M11.
- 1.2.0: M02, M05, M06, M08, M09 y M12.
- `verify_remediation` trata como no comparables los informes de versiones distintas.

### Pruebas y validación
- 566 escenarios de validación y 1.405 casos en la suite.
- 136/136 reglas con par favorable y adverso; 112/112 puntos con todas sus reglas probadas.
- Escenarios vivos para las reglas con sonda de autorización, derechos, condiciones previas, consentimiento, supresión y cifrado.

### Entorno y mantenimiento
- El contenedor de pruebas monta `/tmp` con `exec` para las sondas sintéticas.
- Se regeneraron las plantillas de proyecto (`M05.deny_codes`) y las fichas de herramientas.
- Se completó el caso biométrico en los ejemplos y en el laboratorio.

### Distribución
- `packaging/release.sh` reejecuta suite, docs-check y laboratorio antes de empaquetar, verifica el candidato y hace una prueba de humo.
- La imagen se construye solo para linux/amd64, con UID 10001.

### Licencia
- Apache-2.0, Copyright 2026 Matia Cornejo, con NOTICE y THIRD_PARTY_NOTICES.

### Límites aceptados
Consulta [las decisiones](docs/decisiones/README.md). Son los conectores móvil y de escritorio, M04-V30, los subcriterios GAP y `not_covered`, C25 y las sondas que no producen el `kind` de su regla.
