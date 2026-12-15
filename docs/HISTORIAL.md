> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Historial (no leer salvo necesidad)

Detalle movido desde `ESTADO_Y_PENDIENTES.md`.

## Sesión 2026-10-26: expedientes de validación
- `tests/validation/` (`framework.py`, `scenarios_m01..m12.py`, `fixtures_common.py`, `tls_live.py`, `test_validacion.py`) y `scripts/gen_validacion.py`; `docs/validacion/` generado. 416 escenarios, 88 brechas documentadas sin corregir.
- Métricas calculadas de los escenarios: E% (exigencias del SPEC), R% (reglas que el verificador evalúa sin depender de lo aportado), índice ponderado (crítica 5, mayor 3, menor 1), pass indebido.
- M11 usa un servidor TLS local sintético (`openssl`, sin red externa) para ejercer la sonda `tls-handshake` real; el test se omite si falta `openssl`.
- `scripts/gen_tool_docs.py`: `M04.exports` añadido a las entradas de M04 (`docs/tools/validate_password_storage.md`).

## Hecho en la sesión 2026-10-23/25
- **Configuración y ley:** `docs/GUIA_CONFIGURACION.md`; `docs/normativa/` con la Ley 19.628 versión 2026-12-01 (aún no rige), extracto de artículos, hashes y `CONTRASTE_ORG_BASELINE.md` (criterios del `org-baseline` contra el texto; edad 14 y plazo 30 días respaldados, 16 años para datos sensibles de adolescentes, prórroga de 30 días). `age_rule.sensitive_guardian_below` y `deadline_rule.extension` implementados.
- **Fase 0:** `reason_code` estándar (`EVIDENCE_NOT_PROVIDED`, `REFERENCE_MISSING`, `TARGET_ACCESS_MISSING`, `CAPABILITY_NOT_IMPLEMENTED`, `EVIDENCE_SCOPE_MISMATCH`); manifiesto sin sobrestimar (`implementation_gap`, `point_predicate_evaluated`); digest del snapshot en `context.json` y `artifact_digest` en la referencia; ventana de ingestión en M02; ausente ≠ vacío (M08/M12 `inconclusive` si falta el archivo).
- **Fase 0c:** `triage.json` (lista con envoltura obligatoria): falsos positivos, excepciones con vencimiento, no aplica con fecha de reexamen.
- **Fase 1:** `readers/sqlschema.py` y reglas `M05.NO_ROW_LEVEL_SECURITY`, `PERMISSIVE_POLICY`, `UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE`, `PUBLIC_OBJECT_STORAGE`, `M09.ERASURE_ORPHAN_RISK` (agrupa por causa raíz).
- **Fase 2 (nivel 1):** `readers/code/` (observaciones, registro, paquetes Python/JS-TS/Dart/manifiestos). Reglas: `M02.PERSONAL_DATA_IN_LOG_CALL`, `M07.RIGHT_CAPABILITY_NOT_FOUND`, M05 `NO_SECURITY_DECLARED` por rutas de código, M01 `PII_UNCATALOGED` por modelos de código (normaliza camelCase/snake_case), destinos por paquete con `M10.sdk_table` del operador.
- **syft/grype:** sondas con comando fijo sin shell, sin red, base sin auto-actualización; parsers verificados con salidas reales (`tests/fixtures/build_tools/`); `scanners_dir` en el perfil. Reglas `M12.BUILD_*`.
- **Correcciones por detección:** `env(VAR)` no es secreto (M11); el lector de repositorio ahora lee `.pem/.key/.dart/.svelte/.vue/.sh/Dockerfile/.env.*`; un JSON ajeno con `"properties": true` ya no tumba M01.
- **Controles (opción B):** `ControlResult.optional_rules_without_material`.

## Fases 3–7 del plan (2026-10-25)
- **Fase 3:** `point_eval.py`; los 112 puntos (64 I y 48 P) con evaluador por subcriterios (`SPECS`, `P_SPECS`), 7 reglas existentes remapeadas (`point_map.EXTRA_RULES`).
- **Fase 4:** `catalogs/standards/` construido desde `compliance-security/` (ASVS 345, MASWE 78, Top 10, ISO) más MASVS 24 y TCASVS 132 externos con commit fijado; `scripts/build_standards_catalog.py`, 9 IDs exactos y 40 referencias de superficie verificados (`check_surface_references`), `standard_refs` desde `project_map.json`, `normative_sources` en `context.json`.
- **Fase 5:** 9 reglas de extensión (`PRIVILEGED_MFA_NOT_EVIDENCED`, `APPLICABILITY_RECORD_INCOMPLETE`, `CHANGE_DECISION_MISSING`, `REGION_OUTSIDE_ALLOWED`, `DEADLINE_CAUSE_ACTOR_MISSING`, `AT_REST_ENCRYPTION_NOT_EVIDENCED`, `BIOMETRIC_NOTICE_INCOMPLETE`, `PROVIDER_CONTRACT_METADATA_INCOMPLETE`, `AUTOMATED_DECISION_SAFEGUARDS_MISSING`).
- **Fase 6:** `get_evidence_template` (`evidence_templates.py`; casos `template: true` descartados por `Ctx.envelope`).
- **Fase 2 (nivel 2):** paquetes PHP (Laravel), Go, Java y Kotlin (`php_pack.py`, `go_pack.py`, `java_pack.py`, `kotlin_pack.py`; `tree-sitter-php==0.25.1`, `-go==0.25.0`, `-java==0.23.5`, `-kotlin==1.1.0`); 10 pilas de prueba.
- **Fase 7:** 7 pilas en `tests/fixtures/stacks/` con `tests/integration/test_stacks.py` (cliente MCP real); `scripts/purge_reports.py`; M11 detecta claves entre comillas.

## Problemas del entorno conocidos
La actualización de datos de escáneres se gestiona como una operación separada. Para la inspección local usa la configuración sin red indicada en el README.
- El entrypoint ya tolera la falta de red si `syft`/`grype` están instalados en el volumen `mcp_tools`. La base de `grype` está en el volumen `mcp_grype-db`; se actualiza con un contenedor temporal en red del equipo (comando en `docs/GUIA_CONFIGURACION.md` §9).
- `sudo` de la sesión asistida solo permite comandos de Docker.

## Histórico (sesiones 2026-10-20 a 2026-10-23, todavía vigente)
- Núcleo: contratos `extra=forbid`, agregación `fail>review>inconclusive/unsupported>pass`, redacción, reportes por ejecución, perfil TOML con rutas confinadas.
- Entradas por nivel (global/organización/proyecto) con `extends`; `docs/ENTRADAS.md`. Plantillas en `templates/` (regenerables).

- Lectores: OpenAPI/JSON Schema, destinos, secretos, KDF/hash, manifiestos nativos, registros CSV/JSON/JSONL/SQL y motor de PII (`readers/records.py`, `readers/pii.py`; solo patrones del operador en `reference.PII`).
- Vista por control (`validate_control`, C01–C27), superficies WEB01–DSK10, fichas F01–F10 (112 puntos), trazabilidad TR01–TR09.
- Decisiones abiertas de antes: envoltura obligatoria para `provenance/decisions/credentials` (hoy se acepta lista simple con aviso; `triage.json` sí exige envoltura); M03 sin controles relacionados en el manual (coincide con el catálogo, confirmar si es intencional).
