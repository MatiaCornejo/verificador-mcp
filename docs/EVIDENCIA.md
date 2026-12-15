
# Formato de evidencia aportada (`evidence-cases/1`)

Los casos dinámicos (autorización, restauración, supresión, consentimiento…) los ejecuta el operador y los aporta; el verificador los evalúa. Si el perfil declara `test_targets` y el check tiene `probe_cases`, las sondas HTTP registradas (`authz-probe`, `precondition-probe`, `consent-probe`, `rights-probe`, `erasure-probe`, `crypto-probe`, `audit-probe`, `incident-probe`, `egress-probe`, `seed-canary-routes`, `restore-test`) ejecutan esos casos contra el objetivo de ensayo y los marcan `executed_by_verifier`; los tokens se leen de variables de entorno y nunca se guardan. Quedan marcados `evidence_origin = provided_report`: **un reporte aportado nunca se cuenta como prueba ejecutada por el verificador** (aunque se declare `executed_by_verifier`).

```json
{
  "envelope": "evidence-cases/1",
  "check_id": "M05",
  "artifact_revision": "release-12",
  "scope_id": "web-api",
  "cases": [{"case_id": "c1", "kind": "cross_tenant", "status_code": 403,
             "effects": {"db_writes": 0, "queue_messages": 0, "external_calls": 0, "exports": 0}}]
}
```

- `check_id`, `scope_id` y `artifact_revision` deben coincidir con la solicitud y con `artifact_revision` de la referencia; si no, **no heredan conclusión** y el caso queda `inconclusive`.
- Casos de denegación: se necesita el bloque `effects` completo. Un 403 sin `effects` es `inconclusive`; un 403 con efectos es fallo.
- `kind` desconocido se ignora y se declara en `limitations`.
- Archivo de evidencia **no aportado** => `inconclusive` (p. ej. `decisions.json`, `assessments.json`). Archivo aportado **sin** lo exigido (lista vacía, falta la decisión de un tratamiento) => fallo. Sin `evidence_set_id` no se lee ninguna evidencia y los checks que la usan lo declaran en `limitations`.
- Los `kind` válidos por herramienta están en `docs/tools/<herramienta>.md`.
- Los criterios (`reference`) los fija el operador, nunca el repositorio examinado.

## Superficie del caso
Cada caso puede declarar `"surface": "web" | "api" | "mobile" | "desktop" | "worker"`. `validate_surface_coverage` sólo cuenta un caso para las superficies de esa plataforma; un caso sin `surface` no cuenta para ninguna y uno de API no acredita MOB*/DSK*.

## Archivos con lista (`provenance.json`, `decisions.json`, `credentials.json`)
Pueden ser una lista simple (se acepta, pero se declara que la revisión no está acreditada) o, preferiblemente, estar ligados a la revisión:

```json
{"artifact_revision": "release-12", "scope_id": "web-api", "items": [ ... ]}
```
Otra revisión u otro alcance => ningún elemento se hereda y el caso queda `inconclusive`.

Elementos (`items`):

| Archivo | Check | Campos |
| --- | --- | --- |
| `provenance.json` | M03 | `dataset_id`, `sha256` (`sha256:<hex>`), `provenance` (`synthetic`, `production_copy`, …), `authorization_ref?`, `safeguards?[]`, `claimed_anonymous?`, `transformations?[]` |
| `decisions.json` | M08 | `decision_id`, `treatment_id`, `application`, `scope`, `date`, `approver`, `reviewed_at`, `authenticity?` |
| `credentials.json` | M04 | `user`, `stored` (cadena almacenada, sintética), `group?` (misma contraseña sintética => sal/hash distintos) |

Los criterios (baseline KDF, `synthetic_passwords`, `required_safeguards`, `datasets`) vienen de la referencia del operador, no de estos archivos.

## Exportaciones de datos y logs (M01, M02, M03, M04)
Archivos del conjunto de evidencia, declarados en la referencia. Formatos: `csv`, `json` (lista o `{records|rows: [...]}`), `jsonl` y `sql` de texto (`INSERT`, `COPY ... FROM stdin`, `CREATE/ALTER TABLE`). BSON y conexiones a bases no están soportados. Ningún reporte contiene valores: sólo tipo, conteo y localizador (`archivo:fila N`, `archivo[i]`, `archivo:tabla#n`).

| Regla | Referencia | Qué evalúa |
|---|---|---|
| `M04.*` | `M04.exports: [{export_id, path, fields?}]` | Campos de credencial (por nombre, o `fields` explícitos): KDF contra `M04.baseline`, hash rápido, cifrado reversible, valor legible (candidato a texto plano, `review_required`). |
| `M01.PII_UNCATALOGED` | `M01.data_sources: [{source_id, path}]` | Campos con PII candidata (por patrón o nombre de campo) que no están en `M01.inventory`. |
| `M02.PII_IN_LOG` | `M02.sinks` | PII en sinks prohibidos: patrón validado (RUT, tarjeta) => `failed`; sin validador => `review_required`. |
| `M03.IDENTIFIERS_IN_SYNTHETIC` | `M03.datasets` | Además de las reglas fijas, patrones **validados** de `PII` en datasets declarados sintéticos. |

Los patrones salen de `PII` en la referencia de la organización (`templates/org-baseline.json`): `patterns` (`regex`, `validator`, `confidence`, `context_keywords?`), `field_keywords` y `allowlist`. Validadores disponibles: `rut_cl_modulo11`, `luhn`, `tarjeta_credito`, `ipv4_valido`. Sin `PII`, `M02.PII_IN_LOG` no se evalúa (se declara en `limitations`) y `M01.PII_UNCATALOGED` queda `inconclusive`. Sin coincidencias nunca prueba que no haya datos personales.

## Motivos estándar de un caso sin conclusión (`reason_code`)
Cada caso con `reason` lleva además un código: `EVIDENCE_NOT_PROVIDED` (falta archivo o evidencia), `REFERENCE_MISSING` (falta criterio, baseline o referencia del operador), `TARGET_ACCESS_MISSING` (el adaptador existe pero no hubo acceso al objetivo real, p. ej. la sonda TLS no conecta), `CAPABILITY_NOT_IMPLEMENTED` (sonda o lector inexistente en el producto), `EVIDENCE_SCOPE_MISMATCH` (otra revisión, alcance o formato inválido). Distinguir falta de acceso de falta de implementación es la prueba Y06.

## Digest del snapshot (`artifact_digest`)


## Ventana de ingestión en M02
`M02.sinks[].window = {"from": "...", "to": "..."}` (ISO-8601). Sólo se evalúan las líneas con marca de tiempo dentro de la ventana; las líneas sin marca heredan la decisión de la anterior. Sin marcas de tiempo, el sink queda `inconclusive`. Si una corrección mueve los eventos fuera de la ventana declarada, el resultado también es `inconclusive`: ajusta la ventana a la muestra nueva, actualiza la huella y repite el módulo. Ver el [caso 3](casos-de-uso/casos-de-uso.md#caso-3).

## Triage humano: `triage.json` (lista con envoltura obligatoria)
Registra la revisión de una persona sobre candidatos o fallos. **No cambia el resultado técnico**: el hallazgo sigue visible con la decisión adjunta y `human_review_status` pasa a `provided_review_unverified` sólo si no queda ningún candidato o fallo sin revisión vigente.

```json
{"artifact_revision": "release-12", "scope_id": "web-api", "items": [
  {"finding_ref": {"rule_id": "M11.EMBEDDED_SECRET", "locator": "config/app.toml"},
   "decision": "false_positive", "reviewer": "ana", "date": "2026-10-01",
   "justification": "valor de ejemplo", "expires_on": "2027-04-01"}]}
```
- `decision`: `false_positive` | `accepted_exception` | `not_applicable` | `confirmed`. `accepted_exception` y `not_applicable` exigen `decision_ref` y `expires_on` (fecha de vencimiento o reexamen).
- `locator` es obligatorio (coincide exacto o como prefijo `archivo:`): no se puede ocultar todos los casos de una regla.
- Decisión vencida, incompleta o de otra revisión ⇒ cuenta como no revisada. Un fallo confirmado nunca se convierte en `pass`.

## Plantillas de evidencia: `get_evidence_template`
Herramienta de solo lectura: `get_evidence_template(target_id, check, scope_id, reference_set_id?, kinds?)` devuelve, por archivo de evidencia del check (M02 y M05–M12), la envoltura `evidence-cases/1` con un caso por `kind`, una guía de qué ejecutar y qué reglas alimenta. No escribe archivos ni ejecuta pruebas.
- Cada caso lleva `"template": true` y valores `null`: **el verificador lo descarta y lo declara** mientras no lo completes, así que una plantilla vacía nunca produce `pass`. Para completarlo: ejecuta la prueba, escribe lo observado y quita `template`.
- Con `reference_set_id` genera un caso por cada combinación de `M05.matrix` (con sus dimensiones) y uno `mfa_config` por rol de `M05.privileged_roles`; los casos de la matriz sin `kind` los tipifica el operador.
- Cubre los kinds que el check lee (un test los contrasta con el código). M01, M03 y M04 no tienen plantilla: leen inventarios, exportaciones o referencias. M02 solo genera la plantilla de `audit_tamper`; el registro de logs se aporta como sink declarado (por ejemplo `evidence/qa/events.jsonl`).

