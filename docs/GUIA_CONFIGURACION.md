
> Para activar las sugerencias contextuales y las pruebas por componente consultar [Contexto](contexto.md).

> Remediación exige environment = "isolated_test" y test_profile_checks para los ensayos activos. Ver [cambios y ejemplo](remediacion-ESTADO.md).

# Guía de configuración inicial para evaluar un proyecto

Sirve para cualquier proyecto (web, API, móvil, escritorio). Cada vez que configure uno nuevo, o reconfigure uno existente, siga los pasos en orden. Los ejemplos usan un proyecto ficticio `mi-app`.

> **Principio rector.** El verificador no audita el código por sí solo: compara lo que el proyecto *es* (código, esquemas, manifiestos) y lo que tú *aportas* (criterios y evidencia de pruebas) contra criterios que **fija el operador**. Lo que falte queda en `inconclusive`, nunca en `pass`. Por eso configurar bien significa decidir tres cosas: **qué se examina** (el snapshot), **contra qué criterios** (referencias) y **con qué evidencia** (pruebas que alguien ejecutó).

---

## 0. Mapa rápido

| Quiero… | Dónde |
|---|---|
| Decir qué proyecto se examina | `<WORK_DIR>/app/` (snapshot) y `<WORK_DIR>/target.toml` |
| Fijar umbrales válidos para toda la organización | `<WORK_DIR>/references/org-baseline.json` |
| Describir lo propio de este proyecto | `<WORK_DIR>/references/<target-id>.json` |
| Aportar resultados de pruebas, logs, exportaciones | `<WORK_DIR>/evidence/<evidence-set-id>/…` |
| Ver los reportes | `<WORK_DIR>/reports/<report_id>/report.md` |
| Habilitar la sonda TLS | `target.toml` + `M11.endpoints` en la referencia (§9) |
| Ejecutar las sondas de build (SBOM y vulnerabilidades) | `scanners_dir` + `test_profile_ids` en `target.toml`; modo `isolated_test` (§9) |
| Ver qué evidencia aportar y con qué forma | herramienta `get_evidence_template` (casos `template: true`; `docs/EVIDENCIA.md`) |
| Saber qué referencias normativas se validan | `catalogs/standards/` (se regenera con `scripts/build_standards_catalog.py` desde `compliance-security/`) |
| Borrar reportes antiguos | `scripts/purge_reports.py` (ensayo por defecto; §14) |


Los cuatro directorios que el contenedor ve (`app`, `references`, `evidence` en **solo lectura**; `reports` en escritura) están todos bajo `<WORK_DIR>` (por defecto `~/verificaciones`).

---

## 1. Requisitos previos

Motor Docker local para contenedores Linux, Docker Compose y una carpeta de ensayo. Usa el [README](../README.md) para configurar el cliente y la [guía de Linux](../CONTINUIDAD_LINUX.md) para los ensayos.

## 2. Arranque Docker

Desde la raíz del proyecto comprueba los montajes antes de iniciar la demo.

~~~bash
docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml config
docker compose --env-file docker/demo.env -f docker-compose.yml -f docker-compose.offline.yml up --build -d --wait
~~~

El perfil de ejemplo está en examples/demo/target.toml. Las credenciales, si fueran necesarias, se gestionan fuera del repositorio. La demo se limita a inspección.

## 3. El perfil `target.toml`

Ubicación: `<WORK_DIR>/target.toml`. Las rutas relativas se resuelven respecto a este archivo (en el contenedor, `/work`).

| Campo | Obligatorio | Qué poner | Notas |
|---|---|---|---|
| `target_id` | sí | Identificador del proyecto (`mi-app`) | Debe coincidir con el `target_id` de **toda** llamada. Formato `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` |
| `repository_root` | sí | `./app` | Snapshot del proyecto. No se escribe nunca |
| `reference_root` | sí | `./references` | Aquí van `org-baseline.json` y `<target-id>.json` |
| `evidence_input_root` | sí | `./evidence` | Contiene un subdirectorio por conjunto de evidencia |
| `reports_root` | sí | `./reports` | Salida de cada ejecución |
| `environment` | no | `isolated_test` | Entorno declarado de la app |
| `platforms` | no | Lista de `web`, `api`, `mobile`, `desktop` | Define qué superficies cuentan. Un caso de API **no** acredita móvil |
| `allowed_checks` | no | Lista `M01`…`M12` | Por defecto todos. Útil para limitar el alcance |
| `active_tests_enabled` | no | `false` | Poner `true` solo si va a usar la sonda TLS (§9) |
| `test_profile_ids` | no | `[]` | IDs de perfiles de ensayo autorizados (§9) |
| `test_targets` | no | `[[test_targets]]` (ver §9, sondas HTTP) | Aplicaciones de prueba que las sondas pueden contactar: `id`, `base_url`, `allow_private`, `credentials_env`, `allowed_probes`, `allowed_methods` |
| `runners_dir` | no | `./runners` | Directorio con el procedimiento de restauración de prueba que fija el operador (sonda `restore-test`) |
| `max_input_bytes` / `max_evidence_bytes` | no | 2 MiB / 10 MiB | Archivos más grandes se rechazan |
| `probe_timeout_s` / `check_timeout_s` | no | 60 / 300 | Tiempos máximos |

Ejemplo:

```toml
target_id = "mi-app"
repository_root = "./app"
reference_root = "./references"
evidence_input_root = "./evidence"
reports_root = "./reports"
environment = "isolated_test"
platforms = ["web", "api", "mobile"]
active_tests_enabled = false
test_profile_ids = []
```

Campos extra o desconocidos son un error. No se aceptan rutas absolutas ni escapes (`..`, enlaces simbólicos externos).

---

## 4. Los tres niveles de información

| Nivel | Qué es | Dónde se escribe | Quién lo decide |
|---|---|---|---|
| **Global** | Política fija del verificador (no editable) | — (`get_global_policy`) | El producto |
| **Organización** | Umbrales y criterios reutilizables entre proyectos (edad, plazos, retención, TLS, KDF, backups, patrones de PII…) | `references/org-baseline.json` | Privacidad / Legal / Seguridad |
| **Proyecto** | Lo propio de la app: inventario, destinos, finalidades, canarios, copias, supuestos… | `references/<target-id>.json` | Equipo del proyecto con Privacidad |

Reglas:
- El proyecto declara `"extends": "org-baseline"` y **puede añadir, no redefinir** valores de la organización (un conflicto es error).
- Para conocer exactamente qué pide cada nivel y qué reglas dependen de cada campo, pida la plantilla: herramienta `get_input_template(target_id, level="organization" | "project", checks=[…]?)`. En el repo hay también `templates/*.campos.json` (descripciones) y `templates/*.EJEMPLO.json` (valores de fixture, no reales).
- **El repo examinado nunca fija criterios.** Si un valor sale de un documento del propio proyecto, es una *propuesta* y debe confirmarla el operador.

---

## 5. Paso 1 — La referencia de la organización (`org-baseline.json`)

Se hace una vez por organización y se reutiliza. Estructura (valores de ejemplo del repo; **los valores legales son recomendaciones sin verificar contra la ley, confírmelos con Legal**):

| Sección.campo | Para qué | Ejemplo | Reglas que dependen |
|---|---|---|---|
| `M03.required_safeguards` | Salvaguardas exigidas a copias de producción | `["encrypted"]` | `M03.PRODUCTION_COPY_UNAUTHORIZED` |
| `M04.baseline` | Mínimos de KDF: `argon2 {m_min,t_min,p_min}`, `bcrypt {cost_min}` | argon2 19456/2/1; bcrypt 10 | `M04.PARAMETERS_BELOW_BASELINE`, `FAST_HASH` |
| `M05.special_profiles` | Perfiles especiales (p. ej. menores) | `["minor"]` | `M05.SPECIAL_PROFILE_INHERITED` |
| `M05.age_rule` | `{min_age, exceptions, sensitive_guardian_below?}` | `14, [], 16` | `M05.AGE_RULE_VIOLATED` |
| `M06.policy.encrypted_required` / `retention_days_max` / `rto_s` | Política de backups | `true / 30 / 21600` | M06 |
| `M07.deadline_rule` | `{amount, unit: calendar_days\|business_days, holidays[], extension?}` | `30 calendar_days` + prórroga 30 | `M07.DEADLINE_CRITERION_FAILED` |
| `M07.temporal_cases` | Casos de fecha aprobados por Privacidad `{case_id, expected_due}` | `[]` | idem |
| `M08.geolocation` | `{max_precision_m, min_interval_s}` | `100 / 60` | `M08.GEOLOCATION_EXCEEDS_PURPOSE` |
| `M09.retention` | `{days}` | `90` | `M09.RETENTION_BOUNDARY` |
| `M11.tls_baseline` | `{min_version, …}` | `TLSv1.2` | `M11.TLS_BASELINE_FAILED` |
| `M12.max_advisory_age_days` / `blocking_severities` | Antigüedad máx. de avisos SCA y severidades que bloquean | `30` / `["critical","high"]` | `M12.BUILD_*` |
| `PII.patterns` | Patrones de PII: `{TIPO: {regex, validator?, confidence, context_keywords?}}`. Validadores: `rut_cl_modulo11`, `luhn`, `tarjeta_credito`, `ipv4_valido` | RUT, tarjeta, correo… | `M01.PII_UNCATALOGED`, `M02.PII_IN_LOG`, `M03.IDENTIFIERS_IN_SYNTHETIC` |
| `PII.field_keywords` | Palabras clave de nombre de campo `{keyword, pii_type, confidence}` | `email`, `full_name`, `fitzpatrick`… | `M01.PII_UNCATALOGED` |
| `PII.allowlist` | Falsos positivos `{TIPO: [regex]}` | IP locales | PII |

Cosas que importan:
- **Sin `PII`, las reglas de PII no se evalúan** (M02) o quedan `inconclusive` (M01).
- Las palabras clave se comparan como **subcadena** del nombre del campo, en minúsculas. Elige nombres específicos (`full_name`, no `name`; `image_path`, no `age`, porque `image_path` contiene `age`). Incluye los nombres en el idioma del esquema de **tu** base de datos (inglés, español…).
- Después de editar, valide: `validate_input_file(target_id, level="organization", reference_set_id="org-baseline")`.
- Si cambia `templates/org-baseline.json` en el repo, **copie el archivo** a `<WORK_DIR>/references/` (el script solo lo copia si no existe).

---

## 6. Paso 2 — La referencia del proyecto (`<target-id>.json`)

Formato general:

```json
{
  "artifact_revision": "release-12",
  "extends": "org-baseline",
  "M01": { "…": "…" },
  "M02": { "…": "…" }
}
```

- `artifact_digest` (opcional): sha256 del snapshot, tal como lo informa `context.json` (`repository_digest`) de un reporte previo. Si se fija y no coincide, un `pass` nunca se hereda.
- `artifact_revision` identifica la revisión examinada. Debe coincidir con el identificador de cada archivo de evidencia. Use el commit de la copia de ensayo u otro identificador verificable. Si cambia el código, actualice la revisión y vuelva a obtener evidencia.
- Cada sección `M01`…`M12` agrupa los campos del check.

### 6.1 Campos por check

| Check | Campo | Oblig. | Formato / ejemplo | De dónde sacar la información |
|---|---|---|---|---|
| M01 | `inventory` | sí | `{component, operation, direction (in\|out\|store), field_path, type, classification, purpose, owner, change_status? (new\|modified), decision_ref?}` | OpenAPI/JSON Schema del repo y columnas de SQL (§7.3); `change_status` + `decision_ref` solo en lo nuevo o modificado (regla `M01.CHANGE_DECISION_MISSING`) |
| M01 | `destinations` | sí | `{destination_key, purpose, owner}` (admite comodines `*.proveedor.com`) | URLs literales en código/config, SDK usados |
| M01 | `ignore_hosts` | no | `["localhost","127.0.0.1"]` | Hosts de documentación, herramientas, emuladores |
| M01 | `allowed_permissions` | no | `["android.permission.CAMERA"]` | Manifiestos (móvil/escritorio) |
| M01 | `inventory_required_fields` | no (org) | `["origin","necessity","recipient","retention"]` | Metadatos que cada campo del inventario debe consignar además de los básicos |
| M01 | `data_sources` | no | `{source_id, path}` (ruta **dentro del conjunto de evidencia**) | Migraciones, exportaciones CSV/JSON/JSONL/SQL |
| M02 | `canaries` | sí | `["SYNTH_run1_case1"]` (patrón `SYNTH_<run>_<caso>`) | Los valores que tú siembras en la prueba |
| M02 | `sinks` | sí | `{sink_id, path, allowed}` (path en la evidencia; `allowed:false` = no debe contener PII) | Logs, telemetría, auditoría |
| M03 | `datasets` | sí | `{dataset_id, path}` (ruta en la evidencia) | Datasets de prueba/entrenamiento |
| M04 | `delegated_idp` | no | `"Proveedor de identidad externo"` | Cómo autentica la app |
| M04 | `synthetic_passwords` | no | `{id: valor sintético}` | Para detectar reutilización de sal |
| M04 | `exports` | no | `{export_id, path, fields?}` | Exportaciones de cuentas (§7.3) |
| M05 | `field_allowlist` | sí | `{recurso: [campos]}` | Qué campos puede ver cada rol/recurso |
| M05 | `matrix` | no | `{matrix_id, actor, action, resource, field, tenant, purpose}` | Combinaciones que deben cubrir las pruebas |
| M05 | `auth_markers` | no (org) | `["auth","login","jwt"]`: subcadenas que identifican decoradores, dependencias o middleware de autenticación en rutas de código; sin ellas se usa una lista genérica que el reporte declara | `org-baseline.json` |
| M05 | `public_routes` | no | `["^/health$"]`: regex de rutas públicas por diseño | Rutas sin autenticación intencional |
| M05 | `schema_sources` | no | `[{source_id, path, dialect?}]` en la evidencia, en orden de aplicación (postgresql, mysql, sqlite, sqlserver); sin él se usan los `.sql` de `M01.data_sources` | Migraciones o volcado de esquema |
| M05 | `unauthenticated_roles` | no | `["anon"]` (además de `PUBLIC`) | Roles de base de datos para accesos sin autenticación de tu plataforma |
| M05 | `privacy_defaults` | no | `{clave: valor esperado}` | Valores por defecto de privacidad |
| M05 | `privileged_roles` | no | `["admin","soporte"]` | Roles privilegiados que deben exigir MFA (los fijas tú); cada uno necesita un caso `mfa_config` |
| M06 | `policy.allowed_principals` | sí | `["backup-svc"]` | Quién puede acceder a backups |
| M06 | `device_backup_allowed` | no | `false` | Decisión sobre respaldo en dispositivo |
| M07 | `sources` | sí | `["db","search"]` | Todas las fuentes donde viven datos del titular |
| M07 | `export_fields` | no | `["name","email"]` | Campos de una portabilidad |
| M07 | `authorized_actor_roles` | no (org) | `["dpo"]` | Roles autorizados para suspender, ampliar o rechazar un plazo (con `cause` y `actor_role` en el caso `deadline`) |
| M08 | `treatments` | sí | `{treatment_id, purpose_id, legal_basis_ref, application, scope, decision_required}` | Registro de tratamientos (Legal) |
| M08 | `consent_history_editors` | no | `["admin"]` | Roles que editan el historial de consentimiento |
| M02 | `log_object_names` | no (org) | `["row","payload","body"]`: variables que suelen ser un registro completo | `org-baseline.json` |
| M07 | `right_routes` | no | `[{"right":"erasure","method":"DELETE","path_regex":"/me"}]` | Qué derechos debe atender una ruta de la app |
| M10 | `sdk_table` | no (org) | `{"mixpanel-browser":"*.mixpanel.com","google_fonts":["fonts.googleapis.com","fonts.gstatic.com"]}`: paquete → destino. Si se declara, reemplaza la tabla incluida | `org-baseline.json` |
| M09 | `subject_tables` | no | `["users"]` | Tabla(s) que representan al titular; M09 calcula qué datos personales sobreviven a tu borrado por claves foráneas |
| M09 | `schema_sources` | no | igual que M05 | Esquema SQL |
| M09 | `retention` | no (org) | `{days, update_moves_start, trigger, action, exceptions}` | Regla de retención completa (disparador, duración, acción y excepciones; `exceptions` puede ser `[]` si se declara) |
| M09 | `copy_map` | sí | `[{copy_id: "db"}, …]` | Todas las copias: BD, caché, índice, backup, dataset |
| M10 | `approved` | sí | `{destination_key, fields, region, region_source}` | Destinos de procesamiento aprobados |
| M10 | `ignore_hosts` | no | como M01 | Mantenerlo **igual que M01** |
| M10 | `allowed_regions` | no (org) | `["cl"]` | Regiones de tratamiento permitidas; en `approved` pueden ir `replication_regions`, `support_access` y `subprocessors` `[{name, region}]` |
| M10 | `approved[].role` y `contract` | no | `role:"processor"`, `contract:{object, duration, purpose, data_types, data_subject_categories, rights_obligations, subprocessor_authorization?}` | Contrato con el encargado (art. 15 bis); solo se evalúa si declara `role: processor` |
| M10 | `approved[].contact`, `incident_channel`, `rights_channel` | no | strings | Contacto y vías para incidentes y derechos del encargado (`role: processor`) |
| M11 | `endpoints` | no | `[{host, port}]` | Hosts a los que se aplica la sonda TLS (§9) |
| M11 | `ca_bundle` | no | ruta relativa a `reference_root` | Solo si usa CA propia |
| M12 | `assumptions` | sí | `{assumption_id, category, applicability (required\|not_required\|undecided), scope, decision_ref?}` | Evaluaciones exigibles (p. ej. impacto) |
| M12 | `expected_artifact_digest` | no | `sha256:…` | Digest del build examinado |
| M12 | `applicability_required_fields` | no (org) | `["role","population","approver"]` | Campos que debe consignar cada supuesto de aplicabilidad |
| M08 | `catalog_required_fields` | no (org) | `["status","reviewed_at"]` | Campos que debe consignar cada tratamiento del catálogo |

Notas:
- `region_source: "documented"` + `region` solo si **tú** puedes documentarla; el verificador no la deduce de IP ni DNS (queda `review_required` si es `unknown`).
- `legal_basis_ref`, `classification`, `purpose` y `owner` son decisiones de Privacidad/Legal. Si los propone un asistente, márquelos como pendientes de revisión.
- Un campo opcional vacío deja sus reglas sin evaluar y lo declara en `limitations`.

---

## 7. Paso 3 — La evidencia

### 7.1 Estructura de carpetas

```
<WORK_DIR>/evidence/
  <evidence-set-id>/          # p. ej. mi-app-1, release-12, ensayo-2026-10
    authz-cases.json
    rights-cases.json
    logs/api.log
    migrations/*.sql
    …
```

Se llama a las herramientas con `evidence_set_id="<evidence-set-id>"`. **Si no se indica, no se lee ninguna evidencia** (el resultado lo avisa en `limitations`). Un conjunto por ronda de pruebas o por revisión es una buena práctica.

### 7.2 Casos aportados (`evidence-cases/1`)

Los resultados de pruebas dinámicas los ejecutas tú y los registras así:

```json
{
  "envelope": "evidence-cases/1",
  "check_id": "M05",
  "artifact_revision": "release-12",
  "scope_id": "web-api",
  "origin": "provided_report",
  "cases": [
    {"case_id": "c1", "kind": "cross_subject", "surface": "api",
     "status_code": 403, "foreign_data_returned": false,
     "effects": {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}}
  ]
}
```

- `check_id`, `scope_id` y `artifact_revision` deben coincidir con la llamada y con la referencia; si no, el caso queda `inconclusive` y no hereda conclusión.
- `scope_id` es una etiqueta suya (p. ej. `web-api`) pero **la misma** en la llamada y en el archivo.
- Una denegación (403) sin el bloque `effects` completo es `inconclusive`; con efectos observados es fallo.
- `kind` desconocido se ignora y queda en `limitations`.
- `surface` (`web|api|mobile|desktop|worker`): sin ella el caso no cuenta para ninguna superficie.
- Un reporte aportado **nunca** vale como prueba ejecutada por el verificador.

### 7.3 Qué archivo alimenta cada check

Para obtener un caso de ejemplo por `kind` (con `template: true`, que el verificador descarta hasta que lo complete): herramienta `get_evidence_template` (ver `docs/EVIDENCIA.md`).

| Check | Archivos | `kind` válidos (resumen; detalle en `docs/tools/<herramienta>.md`) |
|---|---|---|
| M01 | migraciones/exportaciones declaradas en `M01.data_sources` | — (opcional) |
| M02 | exportaciones de logs (`sinks[].path`), `observability-cases.json` | `audit_tamper` |
| M03 | `provenance.json` (lista con envoltura) + datasets | — |
| M04 | `credentials.json` (lista con envoltura), `M04.exports` | — |
| M05 | `authz-cases.json` | `cross_subject`, `cross_tenant`, `field_overexposure`, `mass_assignment`, `purpose_bypass`, `stale_authorization`, `positive_control`, `defaults`, `age_boundary`, `special_profile`, `biometric`, `mfa_config` |
| M06 | `backup-cases.json` | `backup`, `backup_access`, `backup_job`, `backup_policy`, `restore_test` |
| M07 | `rights-cases.json` | `receipt`, `delivery`, `deadline`, `right_execution`, `rectification`, `portability`, `idempotency`, `request_history` |
| M08 | `decisions.json` (lista con envoltura), `precondition-cases.json`, `consent-cases.json` | `atomicity`, `consent_history`, `consent_sequence`, `deferred_job`, `geolocation`, `notice_link`, `positive_control`, `biometric_notice` |
| M09 | `erasure-cases.json` | `receipt`, `copy_state`, `control_subject`, `idempotency`, `deferred_job`, `retention_boundary`, `restore`, `positive_control` |
| M10 | `traffic-cases.json` | `outbound`, `blocking_test`, `redirect`, `provider_exit` |
| M11 | `crypto-cases.json` | `key_rotation`, `decrypt_permission`, `tamper`, `tls_report`, `cleartext`, `debuggable`, `credential_revocation`, `env_separation`, `data_store` |
| M12 | `assessments.json`, `m12-cases.json` | `build_report`, `change_review`, `finding_retest`, `rollback_rehearsal`, `repeat_runs`, `incident_signal`, `incident_record`, `human_channel`, `model_version`, `automated_decision`, `incident_signal_definition`, `containment`, `communication_record`; `build_report` admite `report_type: sast` |

### 7.4 Listas con envoltura (`provenance.json`, `decisions.json`, `credentials.json`, `triage.json`)

`triage.json` registra la revisión humana de candidatos y fallos (falsos positivos, excepciones con vencimiento, no aplica con fecha de reexamen). No cambia el resultado técnico; ver `docs/EVIDENCIA.md`.

Aceptan una lista simple (se declara que la revisión no está acreditada) o, preferible:

```json
{"artifact_revision": "release-12", "scope_id": "web-api", "items": [ … ]}
```

Campos de `items`: ver `docs/EVIDENCIA.md` (`dataset_id`, `sha256`, `provenance`… para M03; `decision_id`, `treatment_id`, `date`, `approver`… para M08; `user`, `stored`, `group?` para M04).

**Ausente ≠ vacío.** Si el archivo no existe → `inconclusive`. Si existe pero no trae lo exigido (p. ej. un tratamiento sin decisión) → fallo.

### 7.5 Exportaciones y esquemas (rutas dentro de la evidencia)

Las rutas de `data_sources`, `sinks[].path`, `datasets[].path` y `M04.exports[].path` son **relativas al conjunto de evidencia**, no al repo. Para analizar archivos que ya están en el proyecto (p. ej. migraciones SQL), cópielos a la evidencia:

```bash
mkdir -p ~/verificaciones/evidence/mi-app-1/migrations
cp ~/verificaciones/app/migrations/*.sql ~/verificaciones/evidence/mi-app-1/migrations/
```

y declare en la referencia `"data_sources": [{"source_id": "…", "path": "migrations/<archivo>.sql"}]`. Declare las migraciones **en orden**: M01 reproduce `CREATE/ALTER ... ADD/DROP COLUMN` y compara las columnas vigentes con el inventario (clave `component="sql"`, `operation=<tabla>`, `direction="store"`, `field_path=<columna>`). Formatos admitidos: `csv`, `json`, `jsonl`, `sql` de texto. No BSON ni conexiones a bases.

---

## 8. Paso 4 — Validar y planificar (siempre antes de ejecutar)

Con las herramientas del MCP (todas de solo lectura):

1. `validate_input_file(target_id, level="organization", reference_set_id="org-baseline")`
2. `validate_input_file(target_id, level="project", reference_set_id="<target-id>")`
   - `valid:false` + `problems` → errores de forma (claves desconocidas, tipos, campos de otro nivel).
   - `pending` → campos sin completar. Los *requeridos* bloquean reglas.
3. `plan_verification(target_id, reference_set_id, evidence_set_id)` → por check: referencias faltantes (con nivel y reglas afectadas), archivos de evidencia presentes/ausentes y sondas no disponibles.

El objetivo no es vaciar `pending`, sino que cada pendiente restante sea una decisión consciente.

---

## 9. Paso 5 — Ejecutar

Cada herramienta recibe: `target_id`, `scope_id`, `reference_set_id`, `evidence_set_id` (+ `mode`, `test_profile_id`).

| Herramienta | Check |
|---|---|
| `validate_data_inventory` | M01 |
| `validate_observability_exposure` | M02 |
| `validate_test_data` | M03 |
| `validate_password_storage` | M04 |
| `validate_authorization` | M05 |
| `validate_backups_restore` | M06 |
| `validate_data_subject_rights` | M07 |
| `validate_purpose_prerequisites` | M08 |
| `validate_erasure_restriction` | M09 |
| `validate_processing_destinations` | M10 |
| `validate_crypto_secrets` | M11 |
| `validate_required_assessments` | M12 |

Orden sugerido: empiece por los que son 100 % estáticos y dan resultado sin evidencia dinámica (**M01, M10, M11, M06 móvil**), corrija la referencia hasta que el ruido sea cero, y recién entonces produzca la evidencia dinámica (M02, M05, M07, M08, M09, M12).

Vistas agregadas: `validate_control` (C01–C27), `validate_priority_card` (F01–F10), `validate_surface_coverage` (WEB01–DSK10), `validate_control_traceability`; `list_validation_capabilities` muestra qué puede comprobar cada regla.

Reportes: `<WORK_DIR>/reports/<report_id>/` con `report.md`, `result.json`, `cases.json`, `context.json`, `evidence-manifest.json`. Cada ejecución crea una carpeta nueva. Todo pasa por redacción de secretos y PII.

### Sondas de build (M12): `sbom-syft` y `sca-grype`
Ejecutan `syft` y `grype` (instalados por el entrypoint en `/tools/bin`) sobre el snapshot y evalúan su salida con las reglas `M12.BUILD_*` como **evidencia propia** (`executed_by_verifier`). Comando fijo (lista de argumentos, sin shell), sin red y **sin auto-actualización** de la base de avisos: se informa su fecha y el límite lo fija `M12.max_advisory_age_days`; una base ausente o inválida deja el caso `inconclusive`, nunca `pass`.
1. En `target.toml`: `scanners_dir = "/tools/bin"`, `active_tests_enabled = true` y `test_profile_ids = ["build-scan"]` y `test_profile_checks = { "build-scan" = ["M12"] }` (ajustar a los módulos autorizados).
2. En la referencia (org o proyecto): `M12.max_advisory_age_days`, `M12.blocking_severities` y, para atar el reporte al snapshot, `M12.expected_artifact_digest` = `repository_digest` de `context.json`.
3. Llamar a `validate_required_assessments` con `mode="isolated_test"` y `test_profile_id="build-scan"`.
La actualización de datos de escáneres se gestiona como una operación separada. Para la inspección local usa la configuración sin red indicada en el README.
Un resultado limpio es un snapshot de la base de esa fecha: no prueba ausencia actual de vulnerabilidades. Un SBOM (syft) inventaría componentes; las vulnerabilidades las evalúa grype.

### Sonda TLS

Verifica certificado, nombre y versión TLS de un host. Para usarla:
1. En `target.toml`: `active_tests_enabled = true` y `test_profile_ids = ["tls-1"]` y `test_profile_checks = { "tls-1" = ["M11"] }` (ajustar a los módulos autorizados).
2. En la referencia: `"M11": {"endpoints": [{"host": "api.ejemplo.cl", "port": 443}]}` (y `ca_bundle` si usa CA propia).
3. Llamar a `validate_crypto_secrets` con `mode="isolated_test"` y `test_profile_id="tls-1"`.
Solo un handshake; nunca `verify=False`; rechaza metadata y direcciones link-local. Usa solo hosts que estés autorizado a consultar.

### Sondas HTTP por caso: `authz-probe`, `precondition-probe`, `consent-probe`, `rights-probe`, `erasure-probe`, `crypto-probe`, `audit-probe`, `incident-probe`, `seed-canary-routes`, `egress-probe`
Ejecutan, contra una **aplicación de prueba que tú autorizas**, las acciones sintéticas que tú declaras, y evalúan el resultado con las mismas reglas que la evidencia aportada, pero con origen `executed_by_verifier`. El cliente de la herramienta nunca pasa una URL, un método ni un comando: todo sale del perfil y de la referencia.
1. En `target.toml`: `active_tests_enabled = true`, `test_profile_ids = ["ensayo-1"]` y `test_profile_checks = { "ensayo-1" = ["M05"] }` (ajustar a los módulos autorizados) y un objetivo:
   ```toml
   [[test_targets]]
   id = "main"
   base_url = "http://127.0.0.1:8080"          # solo esquema://host[:puerto]
   allow_private = true                        # obligatorio para loopback/red privada; nunca se contactan metadatos cloud ni link-local
   credentials_env = { alice = "TOK_ALICE", bob = "TOK_BOB" }   # sujeto -> VARIABLE DE ENTORNO con el token; el token nunca va en el perfil ni en los reportes
   ```
2. En la referencia del check, `probe_target` (id del objetivo), `probe_observer` (`{"path": "/ruta/de/contadores"}`: GET que devuelve `db_writes`, `queue_messages`, `external_calls`, `exports`; sin él los efectos no se observan y un 403 queda `inconclusive`) y `probe_cases`: lista de casos `{case_id, probe, kind, steps, observe, vars?}`.
   - `steps`: hasta 12 pasos `{as?, method, path, query?, json?}`; `as` es el sujeto cuyo token se envía; `{var}` toma de `vars`, `{s0.campo}` toma de la respuesta del paso 0.
   - `observe`: qué observación del esquema `evidence-cases/1` produce el caso, con operaciones `const`, `fmt`, `status`, `success`, `json`, `keys`, `contains`, `absent`, `not`, `equals`, `effects`, `effects_total_after`, `egress_hit`, `egress_keys`. Solo se admiten los campos que lista `get_evidence_template` para ese `kind`.
3. Llamar a la herramienta del check con `mode="isolated_test"` y `test_profile_id="ensayo-1"`.
Confinamiento: host exacto del perfil, sin redirecciones, métodos permitidos por objetivo (`allowed_methods`), rutas relativas validadas, cuerpos acotados, verificación de certificado siempre activa, sin credenciales en claro hacia direcciones públicas. En el reporte solo quedan método, ruta, estado y tamaño por paso (nunca cuerpos ni credenciales).

Sondas con particularidades:
- `seed-canary-routes` (M02): `probe_cases` con `vars` `canary*` que cumplan `SYNTH_<run>_<caso>` (si no, no se siembra) y, en cada sink de `M02.sinks`, `fetch: {path}` para leerlo del objetivo tras sembrar (`settle_s` opcional, máx. 10 s).
- `egress-probe` (M10): el verificador levanta un receptor en loopback y lo ofrece como `{sink_url}`/`{sink_host}`; la aplicación lo contacta si no bloquea el destino. Solo se registran método, ruta y las **claves** del cuerpo.
- `restore-test` (M06): el procedimiento lo fijas tú. En `target.toml`: `runners_dir = "./runners"`; en la referencia: `M06.restore_runner = {"executable": "restore-test.sh", "args": ["--namespace", "aislado"], "timeout_s": 60}` (nombre simple, lista de argumentos, sin shell, entorno mínimo). Debe imprimir un JSON con `deleted_markers_served`, `recovery_point_age_s` y `suppressions_applied_before_open`; la duración la mide el verificador con reloj monotónico.
- `crypto-probe` (M11) cubre rotación, permisos de descifrado, alteración de ciphertext y revocación; la sonda TLS (§9) ahora comprueba además que el servidor **rechaza** las versiones inferiores a `M11.tls_baseline.min_version`.
Sin `probe_cases` o sin objetivo autorizado, las reglas de ensayo quedan `not_executed` y se declara; las reglas que evalúan la sonda no se aprueban por defecto.

---

## 10. Cambiar de proyecto

Cierra las conexiones del cliente y conserva los informes. Sigue la sección 4 del README para definir WORK_DIR en otro archivo de entorno y recrear únicamente el servicio dedicado con Compose. Confirma el nuevo objetivo antes de solicitar resultados.

## 11. Cómo leer los resultados

| `technical_result` | Significado |
|---|---|
| `pass` | Todas las reglas ejecutadas pasaron **con la evidencia disponible**; no es cumplimiento legal |
| `review_required` | Hay candidatos que una persona debe revisar |
| `fail` | Hay al menos un fallo técnico confirmado |
| `inconclusive` | Faltó evidencia, referencia o capacidad; nunca se convierte en `pass` |

- Controles (`validate_control`): una regla **condicional** sin material en las entradas no cuenta para el resultado del control y se lista en `optional_rules_without_material` (el control puede dar `pass` si todo lo evaluable pasó). Si no se evaluó ninguna regla, nunca es `pass`.
- `coverage`: `planned = executed + not_executed`. Un `0/N` significa "no hubo con qué evaluar", no "todo bien".
- `limitations` dice qué reglas no se evaluaron y por qué (léalo siempre).
- `evidence_origin`: `static_inspection`, `provided_report` (aportado), `executed_by_verifier` (solo la sonda TLS) o `mixed`.
- `legal_conclusion` es siempre `not_determined`; `human_review_status` (`pending`) es independiente y lo cierra una persona.

---

## 12. Errores frecuentes

| Síntoma | Causa | Solución |
|---|---|---|
| `target_id desconocido` | El `target_id` de la llamada no es el del `target.toml` | Usar el mismo ID |
| `reference_set_id … no existe` | No hay `<reference_root>/<id>.json` | Revisar nombre y carpeta `references/` |
| `evidence_set_id … no existe` | No existe `evidence/<id>/` | Crear la carpeta |
| Reglas de evidencia en `inconclusive` y aviso "No se indicó evidence_set_id" | Llamada sin `evidence_set_id` | Pasarlo |
| Casos `inconclusive` por "artefacto distinto" | `artifact_revision` o `scope_id` del archivo ≠ referencia/llamada | Igualar los tres |
| `error interno del check` en `limitations` | Un archivo del proyecto rompe un lector | Informarlo: es un defecto del verificador (así se detectó el de un JSON ajeno con `"properties": true`) |
| Muchos hosts de documentación en M01/M10 | Falta `ignore_hosts` | Añadirlos (iguales en M01 y M10) |
| `PII_UNCATALOGED` no detecta nada | Palabras clave en otro idioma que el esquema | Ajustar `PII.field_keywords` |
| MCP "failed to connect" tras reconstruir | El contenedor se recreó | `/mcp` para reconectar |
| Cambié `src/` y no se nota | La imagen lleva su propia copia | `docker compose up -d --build` |
| `permission denied … docker.sock` | Usuario fuera del grupo `docker` | `sudo usermod -aG docker $USER` y reiniciar sesión, o `sudo` + registro con `sudo -n docker exec …` |
| Falsos positivos de secretos | Valor `env(NOMBRE)` en config | Ya se ignora; si hay otro patrón, repórtelo |

---

## 13. Lista de comprobación para un proyecto nuevo

- [ ] Docker, Claude Code y este repo listos (§1)
- [ ] Perfil montado y comprobado con Docker Compose.
- [ ] `target.toml`: `platforms` correctas; `active_tests_enabled` según §9 (§3)
- [ ] `org-baseline.json` revisado por Privacidad/Legal/Seguridad y validado (§5)
- [ ] `artifact_revision` fijado (§6)
- [ ] Referencia del proyecto: campos **requeridos** de M01–M12 completos; `ignore_hosts` coherentes; sin marcadores sin resolver (§6)
- [ ] Migraciones/exportaciones copiadas a `evidence/<set>/` y declaradas en `data_sources` (§7.5)
- [ ] `validate_input_file` (org y proyecto) sin `problems`; `plan_verification` revisado (§8)
- [ ] Checks estáticos ejecutados (M01, M10, M11, M06) y referencia afinada (§9)
- [ ] Evidencia dinámica producida: M02, M05, M07, M08, M09, M12 (§7.2–7.4)
- [ ] Todos los checks ejecutados con `evidence_set_id`; reportes archivados (§9, §11)
- [ ] Revisión humana de cada hallazgo (`human_review_status`)

---

## 13b. Lenguajes y frameworks que lee el análisis de código

`list_validation_capabilities` los enumera (`code_packs`). Nivel actual: **Python** (Pydantic/dataclass/SQLAlchemy/Django; rutas FastAPI/Flask con dependencias y decoradores; logging), **JavaScript/TypeScript** (rutas Express-like, NestJS y SvelteKit; interface/type/zod/clases; console y loggers), **PHP** (rutas Laravel con `middleware`/`prefix`/`group`, `$this->middleware`, modelos Eloquent y propiedades tipadas, `Log::`/`error_log`), **Go** (rutas gin/echo/fiber/chi y net/http con `Group`/`Use`, structs con etiqueta `json`, `log`/`slog`/`zap`/`fmt.Print*`, módulos importados), **Java** (Spring MVC y JAX-RS con `@PreAuthorize`/`@Secured`/`@RolesAllowed` como marcadores y `anyRequest().authenticated()` como guarda global; records, entidades JPA, Lombok y DTO; `log.*` y `System.out`), **Kotlin** (Spring como Java y Ktor con `routing`/`route`/`authenticate`; `data class`; `log.*` y `println`), **Dart/Flutter** (clases con campos, logging, importaciones) y **manifiestos de dependencias** (npm, pub, pypi, composer, go, maven, cocoapods, rubygems, nuget). El código en otros lenguajes (Swift, C#, Ruby, Rust…) se **declara como no analizado** en `limitations`; no se aprueba por omisión. Los parsers (tree-sitter) vienen empaquetados en la imagen y no descargan nada en ejecución. Añadir un lenguaje es añadir un archivo en `src/verificador_mcp/readers/code/` y su fixture.

**Pilas validadas con fixtures** (`tests/fixtures/stacks/`, una versión correcta y una defectuosa por pila, evaluadas por M01–M12 con un cliente MCP real; `tests/integration/test_stacks.py`): API Python + PostgreSQL, Node/Express + MySQL, PHP/Laravel + MySQL, Go + SQLite, Java/Spring + PostgreSQL, Kotlin/Ktor + PostgreSQL, C# + SQL Server, Flutter (móvil), Electron (escritorio) y un proyecto sin OpenAPI, esquema ni código reconocible (no puede dar `pass`). C# (con SQL Server) queda como ejemplo de lenguaje no analizado: su código se declara y no se aprueba por omisión. Para añadir una pila: crear `tests/fixtures/stacks/<pila>/{correct,defective}/{app,evidence}` y un `stack.json` con la referencia, las reglas sembradas (`defects`) y las extensiones no analizadas (`unanalyzed`).

**Tabla de SDK**: los paquetes que implican un destino de datos se declaran en `M10.sdk_table` (organización): `{paquete: destino o [destinos]}`; una dependencia es un indicio, no tráfico observado.

Todo lo que el análisis de código encuentra es un **indicio con localizador**: un marcador de autenticación no prueba autorización efectiva, y un nombre de variable no prueba que contenga datos personales.

## 14. Límites que debe conocer

- Existen **tres sondas activas** (`tls-handshake`, `sbom-syft`, `sca-grype`). Las 11 restantes (autorización, restauración, supresión, consentimiento, incidentes, etc.) no existen: esos checks dependen de evidencia que tú aportas, y `complete_delivery` es `false`.
- Móvil/escritorio: solo manifiestos y evidencia aportada, sin conector de dispositivo.
- El análisis estático cubre OpenAPI/JSON Schema, SQL declarado, URLs literales, secretos con detectores declarados, KDF y manifiestos. **No analiza el código de la aplicación** (rutas sin autenticación, logs con datos sensibles, ausencia de endpoints de derechos).
- Los mapeos regla→control y regla→punto de ficha son propuestas (`agent_proposed`).

- Normativa de consulta: `docs/normativa/README.md` (no sustituye al SPEC).
