> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Plan de reducción de gaps (SPEC v2.2 / Ley 21.719) y estado de avance

> Copia versionada del plan aprobado el 2026-10-24 (el original vive fuera del repo, en `~/.claude/plans/`). Este bloque se actualiza al avanzar; el cuerpo de abajo es el plan tal como se aprobó, con una corrección posterior (G5: las 46 pruebas de aceptación sí estaban etiquetadas).

## Estado de las fases (actualizado 2026-10-25)
| Fase | Contenido | Estado |
|---|---|---|
| 0 | Métricas honestas, `reason_code`, digest del snapshot, ventana M02, `--run-acceptance` | **Hecha** |
| 0c | Triage humano (`triage.json`) | **Hecha** (decisión: mantener visible, sin cambiar el resultado técnico) |
| 1 | Esquema SQL: RLS, privilegios a roles no autenticados, FK de borrado, buckets (PostgreSQL/MySQL/SQLite/SQL Server) | **Hecha** |
| 2 | Adaptadores de código: Python, JavaScript/TypeScript, Dart/Flutter y manifiestos | **Nivel 1 y nivel 2 hechos** (PHP, Go, Java, Kotlin). Pendiente el nivel 3 (Swift, C#, Ruby, Rust) |
| 3 | Evaluadores propios por punto de ficha (SPEC §29) | **Hecha**: `point_eval.py`, los 112 puntos (64 I + 48 P) con subcriterios. En los I una parte sin regla es `unsupported` y bloquea `pass` (quedan 21 tras cerrar 12 con reglas de metadatos); en los P es `not_covered` y solo se declara (el SPEC fija su resultado en las pruebas de aceptación) |
| 4 | Catálogo local de referencias normativas, `standard_refs`, versión de la ley en `context.json` | **Hecha**, construida desde `compliance-security/` (ASVS 5.0.0, MASWE 1.0, Top 10 2025, ISO 27001/27002/27034, grupos MASVS) más MASVS 2.1.0 y TCASVS 5.0.2 de la fuente oficial con commit fijado. Verificados: 9 IDs exactos, 40 referencias de superficie y las referencias en texto de las 9 familias TR (ASVS, MASVS y TCASVS resuelven; 37 de 59 numerales ISO 27002 no están en el documento ISO del proyecto). SSDF: no está en la carpeta ni lo cita el SPEC |
| 5 | Reglas nuevas: G12 región permitida (M10), G13 registro de aplicabilidad (M12), G16 MFA (M05), G17 causal/actor de plazos (M07), G18 `decision_ref` (M01), cifrado en reposo, aviso biométrico, contrato con encargados, decisiones automatizadas; `docs/PROPUESTA_SPEC_2_3.md` | **Hecha** (9 reglas de extensión pendientes de aprobación de Legal): G16 (MFA), G13 (aplicabilidad), G18 (decisión del cambio) y G12 (región permitida), G17, cifrado en reposo, aviso biométrico, contrato con encargados y decisiones automatizadas; ver `docs/PROPUESTA_SPEC_2_3.md` |
| 6 | `get_evidence_template` (plantillas y casos M05 desde la matriz); **sondas syft/grype**; activar `M11.endpoints` | `get_evidence_template` **hecha** (G15); sondas syft/grype **hechas**; pendiente `M11.endpoints` (requiere autorización del operador) |
| 7 | Fixtures de varias pilas (`tests/fixtures/stacks/`), purga de reportes, documentación final | **Hecha**: 7 pilas (Python+PostgreSQL, Node+MySQL, PHP+MySQL, Go+SQLite, Flutter, Electron, proyecto vacío), `scripts/purge_reports.py`, guía actualizada; el proyecto de ejemplo revalidado con la CLI |

Decisión de diseño tomada durante la ejecución: una regla **condicional sin material** no cuenta para el resultado de un control y se lista en `optional_rules_without_material` (opción B); si no se evaluó ninguna regla el control nunca es `pass`.

---

# Plan: reducir los gaps entre el verificador, el SPEC v2.2 y la Ley 21.719

## Context
Tras evaluar 12 checks sobre el proyecto de ejemplo, la mayoría da `inconclusive`. La auditoría (código del MCP, `SPEC_AUTOMATIZACIONES.md`, texto vigente de la ley en `docs/normativa/`, fuentes oficiales OWASP) muestra que el problema no es solo falta de evidencia del operador: **el verificador no inspecciona el código de la aplicación**, que es justamente lo que el SPEC §27 pide para los 64 puntos de implementación (`Fxx.Iyy`: "propiedad a inspeccionar en la aplicación existente"), y sus métricas de cobertura sobrestiman lo que se verifica. Objetivo: cerrar esos gaps por fases entregables, sin salirse del límite del producto (verificar, no implementar negocio) y sin tocar la regla de que falta de evidencia nunca es `pass`.

Decisiones del usuario: (1) incluir además reglas nuevas derivadas de la ley, marcadas como extensión fuera del SPEC; (2) el análisis estático cubre los lenguajes más comunes (Python, JavaScript/TypeScript, PHP, Go, Dart/Flutter y, en etapas siguientes, Java/Kotlin, Swift, C#); (3) **todo debe servir para cualquier proyecto, no solo el proyecto de ejemplo**.

## Principio de genericidad (aplica a todas las fases)
- **Ningún nombre de proyecto, proveedor ni framework concreto en `src/`.** Lo específico de un proyecto vive solo en su referencia (`<target-id>.json`) y en la `org-baseline`; lo específico de una tecnología vive en un *paquete de patrones* (lenguaje, framework, dialecto SQL, formato de manifiesto) registrado en un registro, igual que los checks (`registry.py`).
- **Detección por artefactos, no por nombre:** el framework se infiere de manifiestos (`package.json`, `composer.json`, `go.mod`, `pubspec.yaml`, `pyproject`/`requirements`, `build.gradle`, `Package.swift`, `*.csproj`) y de importaciones. Tecnología no reconocida ⇒ `unsupported` con motivo `CAPABILITY_NOT_IMPLEMENTED`, nunca `pass` ni silencio.
- **Cada regla es neutra respecto de la pila:** las observaciones (`Dto`, `Route`, `LogCall`, `Outbound`, `CryptoCall`, tablas/columnas/políticas) son un contrato común; los paquetes de patrones solo las producen.
- **Plataformas:** web, API, móvil y escritorio por igual (el SPEC §36 los exige); las observaciones declaran `surface` y no se cuentan entre plataformas.
- **Criterio de aceptación de genericidad:** (a) un test que falla si `src/` contiene nombres de proyectos/proveedores de los ejemplos (p. ej. el nombre de este primer proyecto o de su BaaS); (b) la suite se valida sobre **varias pilas sintéticas** en `tests/fixtures/stacks/` y no solo sobre el proyecto de ejemplo.

## Gaps encontrados (con evidencia)
| # | Gap | Evidencia |
|---|---|---|
| G1 | 80 de 112 puntos de ficha solo se evalúan con evidencia dinámica; 40 de 64 propiedades `I` no tienen ninguna regla estática. 8 de 27 controles (C03, C07, C08, C09, C10, C13, C20, C26) solo tienen reglas dinámicas | cálculo sobre `point_map.TABLE` y `control_map.CONTROL_RULES` (clasificación aproximada: regla estática = lee código, esquemas o manifiestos) |
| G2 | No hay lectores de código: M01 solo OpenAPI/JSON Schema/SQL declarado; M10 solo URL literales + 7 SDK; M11 solo 4 detectores; M02 no analiza llamadas de logging; M05 no identifica puntos de control de autorización en código | `limitations` de los reportes; `m01_inventory.py`, `m10_destinations.py`, `m11_crypto.py` |
| G3 | El SQL de migraciones solo se usa para columnas: no se analizan RLS ni políticas permisivas, `grant ... to anon`, claves foráneas `ON DELETE SET NULL/CASCADE` ni buckets públicos | en el proyecto de ejemplo: `grant select on public.profiles to anon`; `lesion_cases.patient_id ... on delete set null` (datos de salud huérfanos al borrar usuario) |
| G4 | El mapeo punto→regla es grueso (`agent_proposed`, `requirement_coverage=partial`). El SPEC §29 exige evaluador con aserciones por punto; hoy se reutilizan reglas M genéricas. El manifiesto marca los 112 puntos `implemented_tested`, lo que sobrestima | `point_map.py`, `build-manifest.json` (`points_fully_tested: 112`, todos `partial`) |
| G5 | Vocabulario del SPEC §36.1 ausente: no existe `implementation_gap` ni el motivo `TARGET_ACCESS_MISSING` (Y06). Las 46 pruebas de aceptación (T/X/Y) tienen test etiquetado, pero el manifiesto las deja `not_run_by_manifest` (nunca las ejecuta). *Corrección:* una versión anterior de este plan decía que faltaban etiquetas; era un error de mi búsqueda (el manifiesto las encuentra todas) | `grep` en `src/`; `manifest.py` |
| G6 | `standard_refs` vacío en todos los hallazgos; las 9 referencias exactas del catálogo están `project_reference_to_cotejar`. Los IDs son resolubles: verifiqué en los archivos oficiales ASVS v5.0.0 que existen 8.2.2, 8.2.3, 8.3.1, 11.4.2 y 14.2.7; TCASVS 5.0.2 publica V1–V6; MASVS-PRIVACY-1 responde en el repo oficial 2.1.0 | `catalogs/…json` `selected_exact_project_references`; fetch a GitHub |
| G7 | `artifact_revision` es un valor declarado por el operador y nunca se contrasta con el contenido del snapshot (no hay digest del repositorio examinado) | `checks/base.py:56`, `runner.py` |
| G8 | M02: la "ventana de ingestión" del SPEC §11 solo existe como texto en `limitations`; no hay lógica | `m02_observability.py:45` |
| G9 | 11 sondas dinámicas inexistentes (`complete_delivery=false`); `syft`/`grype` instalados en el contenedor pero sin uso (M12.BUILD_*) | `docs/ESTADO_Y_PENDIENTES.md` |
| G10 | Obligaciones de la ley sin regla en el SPEC: cifrado/seudonimización en reposo (art. 14 quinquies a), información específica del tratamiento biométrico (art. 16 ter a–d), contenido mínimo del contrato con encargados (art. 15 bis), salvaguardas de decisiones automatizadas (art. 8 bis: explicación, intervención humana, revisión) solo parcialmente en C23 | `docs/normativa/ARTICULOS_RELEVANTES.md` |
| G11 | Valores del `org-baseline` sin respaldo legal (retención 90 días, geolocalización 100 m/60 s) y estándares de seguridad/información que la Agencia fijará por instrucción general (art. 14 septies) | `templates/org-baseline.json`; `CONTRASTE_ORG_BASELINE.md` |

## Gaps adicionales: comparación con el capítulo 3 de la propuesta (verificados en código)
Los conteos de la propuesta coinciden con el catálogo: 64 propiedades `I` y 48 escenarios `P` por ficha, 27 controles, 12 checks, 9 familias TR. Los capítulos TCASVS V1–V6 del texto coinciden con el repositorio oficial 5.0.2. Los estados de copia de M09 (eliminado, restringido, excepción, pendiente, fallido) sí están implementados.
| # | Lo que pide la propuesta | Estado en el MCP | Acción |
|---|---|---|---|
| G12 | M10: "contrastar destinos con **allowlist nacional**"; supuesto Chile; un flujo internacional activa C24; comprobar soporte remoto, subencargados, analítica, replicación y respaldos | **No cumple:** `M10.UNKNOWN_PROCESSING_LOCATION` solo mira si la región está documentada; no compara contra regiones permitidas ni modela soporte/subencargados/réplicas | Fase 5: `M10.allowed_regions` (org-baseline, criterio del operador), campos `support_access`, `subprocessors`, `replication_regions` en `approved`, regla `M10.REGION_OUTSIDE_ALLOWED` (candidato "posible transferencia internacional, activar C24") |
| G13 | "Aplicabilidad legal": por operación, registrar sujeto, vigencia, rol, finalidad, población, categoría de datos, decisión sí/no/pendiente, razón y aprobador; la duda es **Pendiente**, no "No aplica" | **No cumple:** `M08.treatments` y `M12.assumptions` no exigen rol, población ni categoría; no hay regla que detecte un registro incompleto | Fase 5: `M12.APPLICABILITY_RECORD_INCOMPLETE` (metadatos; campos exigidos fijados por el operador en la referencia) |
| G14 | Tabla de estados: "No aplica justificado" requiere persona competente, hechos y **fecha de reexamen**; F10: excepciones con **alcance y vencimiento**; pendiente 5: **manejo de falsos positivos** y responsables de revisión | **No cumple:** `provided_review_unverified/verified` existe en `contracts.py` pero nada lo produce; no hay forma de registrar triage; un falso positivo (como el de M11) solo se corrige cambiando código | Fase 0c (nueva): evidencia `triage.json` con envoltura de revisión (ver abajo) |
| G15 | M05: "**generar** casos positivos y negativos" desde la matriz actor/acción/recurso/campo/tenant/finalidad | **No cumple:** solo exige que existan casos para cada combinación (`MATRIX_NOT_COVERED`); no genera el plan de pruebas | Fase 6: `get_evidence_template` genera los casos desde `M05.matrix` (cada uno inconcluso hasta completarse) |
| G16 | F04.I3 (y SPEC §30.3): MFA al personal privilegiado según baseline; revocación efectiva | **No cumple:** no hay regla de MFA | Fase 5: `M05.PRIVILEGED_MFA_NOT_EVIDENCED` (baseline del operador + evidencia de configuración) |
| G17 | F06.I3: suspensión, ampliación o rechazo del plazo con **causal y actor autorizado**; alerta antes del vencimiento | **Parcial:** M07 recalcula plazo y prórroga, pero no valida causal ni actor | Fase 5: ampliar `M07.DEADLINE_CRITERION_FAILED` con campos `cause` y `actor_role` exigidos cuando hay suspensión/ampliación |
| G18 | M01: "100 % de campos/destinos nuevos clasificados, con fin, dueño **y decisión**" | **Parcial:** se exigen clasificación, finalidad y dueño; no hay decisión | Fase 5: `decision_ref` opcional en `M01.inventory`; ausencia en elementos nuevos ⇒ `review_required` |
| G19 | Pendiente 5: protección y **retención de la evidencia**; evidencia sin datos personales | **Parcial:** redacción y hashes sí; no hay política de retención ni purga de `reports/` | Fase 7: documentar retención en la guía y añadir `scripts/purge_reports.py` solo bajo orden explícita del operador (nunca automático) |
| G20 | F10 cita NIST SSDF 1.1; la propuesta exige fijar la vigencia legal y las instrucciones de la Agencia antes de aprobar | **Parcial:** SSDF no está en `compliance-security/` ni en el SPEC; el reporte no registra qué versión de la ley se usó | Fase 4: SSDF como fuente de referencia en el catálogo local; `context.json` guarda el hash de `docs/normativa/` y su fecha de versión |

### Fase 0c — Triage humano, excepciones y falsos positivos (nueva, depende de una decisión)
- Evidencia `triage.json` (lista con envoltura `{artifact_revision, scope_id, items}`, patrón existente de `Ctx.bound_list`): cada ítem `{finding_ref (rule_id + localizador), decision: false_positive | accepted_exception | not_applicable | confirmed, justification, reviewer, date, expires_or_reexamine_on, decision_ref}`.
- Reglas del SPEC que se respetan: la decisión se registra con su origen y se marca `provided_review_unverified` (no `verified` salvo mecanismo confiable del perfil); un ítem vencido, de otra revisión o sin justificación/fecha **vuelve a pendiente**; un **fallo confirmado nunca** se convierte en `pass` (una excepción aceptada se reporta, no se aprueba); `not_applicable` exige `decision_ref` y fecha de reexamen futura.
- Resultado: `human_review_status` pasa de `pending` a `provided_review_unverified` por caso revisado; el hallazgo sigue visible con la decisión adjunta.

## Enfoque por fases (cada fase es entregable y deja 270+ tests en verde)

### Fase 0 — Honestidad de métricas y contratos (rápida, sin dependencias nuevas)
- `manifest.py`: estados separados `implemented_tested` (regla probada) vs `point_predicate_evaluated` (el predicado del punto tiene aserción propia) y `implementation_gap` para lo no cubierto; `summary` deja de reportar `points_fully_tested: 112`.
- `contracts.py` / `checks/base.py`: motivos estandarizados (`TARGET_ACCESS_MISSING`, `EVIDENCE_NOT_PROVIDED`, `BASELINE_MISSING`, `CAPABILITY_NOT_IMPLEMENTED`) en `Case.reason`; reutilizar el campo `reason` existente.
- `repo_digest.tree_digest` calcula la huella del árbol a partir de las rutas ordenadas y sus contenidos. Revisar `context.json` frente al `artifact_digest` esperado y los bloqueos de revisión.
- M02: implementar la ventana de ingestión (`M02.sinks[].window` opcional; casos fuera de la ventana no cuentan).
- `manifest.py --run-acceptance`: ejecuta la suite con pytest (`--junitxml`) y registra el resultado real de cada ID T/X/Y en lugar de `not_run_by_manifest`.

### Fase 1 — Análisis estático de esquemas de datos (cualquier motor y herramienta de migraciones)
- Nuevo `readers/sqlschema.py` sobre `readers/records.py` (`schema_events`, `_find_statement_end`, `CREATE_TABLE`/`ALTER_TABLE`) con modelo común: tablas, columnas, claves foráneas con comportamiento de borrado (`CASCADE`/`SET NULL`/`RESTRICT`/ninguno), restricciones de acceso por fila u objeto, privilegios otorgados a roles no autenticados o públicos, y almacenamiento de objetos con acceso público.
- **Dialectos como paquetes de patrones:** PostgreSQL (incluye políticas de seguridad por fila, comunes en BaaS), MySQL/MariaDB, SQLite y SQL Server. Lo que un dialecto no expresa (p. ej. seguridad por fila fuera de PostgreSQL) se declara `unsupported` para ese dialecto en lugar de aprobarse. **Etapa siguiente:** formatos de migración de ORM/herramientas (Django, Alembic, Prisma, Laravel, Rails, Flyway, Liquibase, EF Core) como lectores adicionales con el mismo modelo.
- Reglas nuevas, **neutras respecto del motor** (estáticas, `candidate_requires_review`, `agent_proposed`), con `RuleSpec` y mapeo en `point_map.py`/`control_map.py` solo hacia checks que el catálogo asigna:
  - M05: `NO_ROW_LEVEL_SECURITY` (tabla con datos del inventario sin mecanismo de restricción por fila reconocido en su dialecto), `PERMISSIVE_POLICY` (condición siempre verdadera), `UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE`.
  - M09: `ERASURE_ORPHAN_RISK` (FK que al borrar al titular deja filas con datos personales sin eliminar: `SET NULL`/sin acción) → alimenta `UNACCOUNTED_COPY`/`ACCESSIBLE_RESIDUAL` (C06/C09, F05).
  - M01/M05: almacenamiento de objetos público con datos clasificados.
- "Datos personales" siempre sale del inventario/`PII.field_keywords` del operador, no de nombres fijos de tablas.
- Tests: defectuoso y correcto por regla **y por dialecto**, con fixtures sintéticos propios (no extractos del primer proyecto).

### Fase 2 — Marco de adaptadores de código por lenguaje
- Nuevo paquete `readers/code/`: interfaz común `extract(path, bytes) -> list[Observation]` con observaciones tipadas: `Dto(field, type, locator)`, `Route(method, path, auth_markers, locator)`, `LogCall(args, locator)`, `Outbound(url|package, locator)`, `CryptoCall(kind, params, locator)`, `PurposeGate(locator)`. Cada lenguaje es un "paquete de patrones" que declara lo que reconoce (exigencia del SPEC §23: "indicar lenguajes y patrones realmente reconocidos") y lo que no.
- Parsers: Python con `ast` de la biblioteca estándar; resto con `tree-sitter` + `tree-sitter-language-pack` (existe 1.22.1; verificar al inicio de la fase que cubre Dart, PHP, Go, TS, Java, Kotlin, Swift, C# y que instala en `python:3.12-slim`; fijar versión en `requirements.lock`). Solo parseo, nunca ejecución; archivos hostiles se tratan como datos (límite de tamaño ya existente `max_input_bytes`).
- Registro de paquetes de patrones (`readers/code/registry.py`): añadir un lenguaje o framework es añadir un archivo y su fixture; no se toca ningún check. La selección es por detección (manifiestos e importaciones), nunca por nombre de proyecto.
- Orden de lenguajes y frameworks (los más comunes): **Nivel 1** Python (Pydantic, FastAPI, Flask, Django), JavaScript/TypeScript (Express, NestJS, Next.js, SvelteKit, React/Vue), Dart/Flutter. **Nivel 2** PHP (Laravel, Symfony), Go (net/http, Gin, Echo), Java/Kotlin (Spring, Android). **Nivel 3** Swift (iOS), C# (ASP.NET, .NET desktop), Ruby (Rails) y Rust (Actix/Axum) si hay demanda. Escritorio: Electron (JS/TS), Tauri (Rust), .NET (C#).
- Cada paquete declara en `list_validation_capabilities` los lenguajes, frameworks y patrones que reconoce y los que no.
- Conexión a checks existentes (sin inventar reglas del SPEC donde ya existen):
  - M01: `Dto` ⇒ inventario (campo de modelo sin catalogar ⇒ `UNCLASSIFIED_FIELD`), solución al hueco de FastAPI sin OpenAPI.
  - M05: `Route.auth_markers` ⇒ `NO_SECURITY_DECLARED` (presencia de `Depends(get_current_user)` o middleware es un indicio, nunca prueba de autorización efectiva, como exige el SPEC §14).
  - M02: `LogCall` con identificadores que coinciden con `PII.field_keywords` o con objetos completos (`{row}`) ⇒ candidato `AMBIGUOUS_PATTERN`/`PII_IN_LOG`.
  - M07/M09: inventario de rutas de derechos (export, delete, rectify) frente a `M07.sources`/`copy_map` ⇒ `INCOMPLETE_RIGHT_EXECUTION` estático ("capacidad inexistente en la API examinada").
  - M10: manifiestos de dependencias (`package.json`, `pubspec.yaml`, `pyproject`/`requirements`, `composer.json`, `go.mod`, `build.gradle`, `Podfile`) contra una tabla SDK→destino declarada en la referencia (`M10.sdk_table`), no incrustada.
  - M11/M04: ampliar detectores de secretos y de KDF por lenguaje; ignorar referencias `env(…)` (ya hecho).
- Tests por lenguaje y regla (defectuoso/correcto) + una prueba de integración con un repositorio sintético por lenguaje (`tests/fixtures/stacks/`).
- La tabla SDK→destino, los nombres de rutas de derechos (exportar, borrar, rectificar) y las palabras clave de PII son **criterios del operador** en la referencia (con valores iniciales en `templates/`), nunca listas fijas en el código.

### Fase 3 — Evaluadores por punto de ficha (SPEC §29)
- Reemplazar el mapeo grueso por evaluadores con aserciones propias para los puntos `I` priorizados: F03 (campos, defaults, avisos), F04 (acceso, KDF, TLS, auditoría), F05 (retención/supresión/copias), F08 (encargados/destinos), F10 (build). Cada evaluador consume observaciones de Fases 1–2 y devuelve `point_results` con subcriterios; `card.py` y `point_map.py` conservan `requirement_coverage` real (`partial`/`full`).
- Los 48 escenarios `P` siguen dependiendo de evidencia aportada y se declaran así.
- X14: una evidencia compartida entre fichas no se cuenta dos veces.

### Fase 4 — Referencias normativas exactas
- Script `scripts/build_standards_catalog.py` (se ejecuta una vez, nunca en tiempo de ejecución, conforme al SPEC §31): descarga de etiquetas fijadas (ASVS v5.0.0, MASVS 2.1.0, TCASVS 5.0.2), guarda ID, capítulo, nivel, `source_uri` y sha256 en `catalogs/standards/`. ISO: solo ID y localizador, sin texto protegido.
- `traceability.py` y `report`: poblar `standard_refs` de los hallazgos con IDs resueltos (`official_identifier_checked`), manteniendo capítulos como `chapter` y `mapping_validation: requires_human_justification`; actualizar `selected_exact_project_references` a `official_identifier_checked`.
- Los IDs de TCASVS y MASVS-PRIVACY-n se leen del catálogo local y se verifican uno por uno en esta fase; no se inventa ninguno.

### Fase 5 — Reglas nuevas derivadas de la ley (extensión fuera del SPEC v2.2)
- Documentar primero `docs/PROPUESTA_SPEC_2_3.md` (fundamento por artículo, criterio técnico, entradas, límite humano). No se edita `SPEC_AUTOMATIZACIONES.md`; el usuario y Legal lo aprueban después.
- Reglas (mapping_state `proposed_extension`, siempre con revisión humana pendiente):
  - `M11.AT_REST_ENCRYPTION_NOT_EVIDENCED` (art. 14 quinquies a): almacén con datos clasificados sin cifrado/seudonimización declarados en configuración o evidencia.
  - `M08.BIOMETRIC_NOTICE_INCOMPLETE` (art. 16 ter): aviso biométrico sin sistema, finalidad, período o forma de ejercer derechos (comprobación de metadatos).
  - `M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE` (art. 15 bis): encargado sin objeto, duración, finalidad, tipo de datos, categorías de titulares, derechos/obligaciones ni autorización de subencargado.
  - `M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING` (art. 8 bis): decisión automatizada sin canal de explicación, intervención humana o revisión (metadatos; complementa C23).
- Cada regla con test defectuoso y correcto; la ley guardada se cita desde `docs/normativa/`.

### Fase 6 — Dinámicas y generación de evidencia
- Herramienta de solo lectura `get_evidence_template(check)` que genera plantillas con encabezado correcto y valores sin completar que producen `inconclusive`/fallo (nunca `pass`), con instrucciones de ejecución para el operador. Reutiliza `inputs.py` y `docs/EVIDENCIA.md`.
- Integración de `syft`/`grype` en M12.BUILD_* (lectores CycloneDX y JSON de grype; sondas de comando fijo). **Requiere confirmar antes** actualizar la regla de `CLAUDE.md` "solo existe la sonda tls-handshake" y registrar la sonda en `probes/__init__.py`.
- Activar `M11.endpoints` para el proyecto de ejemplo (única sonda real) con autorización del operador.

### Fase 7 — Validación multi-proyecto y documentación
- Fixtures de pilas sintéticas en `tests/fixtures/stacks/` (cada una con una versión correcta y una defectuosa): API Python + PostgreSQL; Node/Express + MySQL; PHP/Laravel + MySQL; Go + SQLite; Flutter (móvil); Electron (escritorio); y un proyecto sin OpenAPI ni esquema declarado (debe producir `unsupported`/`inconclusive`, no `pass`). Una prueba de integración por pila ejecuta M01–M12 con cliente MCP real.
- Regenerar docs por herramienta, ejemplos y manifiesto; actualizar `docs/GUIA_CONFIGURACION.md` (qué lenguajes/frameworks se reconocen, cómo declarar la tabla de SDK, cómo añadir un paquete de patrones) y `docs/ESTADO_Y_PENDIENTES.md`.
- El proyecto de ejemplo queda como **un** caso de validación real más: revalidar `~/verificaciones` y comparar con la tabla de hoy.

## Archivos críticos
`src/verificador_mcp/`: `manifest.py`, `contracts.py`, `runner.py`, `checks/base.py`, `checks/m01…m12*.py`, `readers/records.py`, nuevos `readers/sqlschema.py` y `readers/code/*`, `point_map.py`, `control_map.py`, `card.py`, `traceability.py`, `inputs.py`; `catalogs/standards/` (nuevo); `scripts/build_standards_catalog.py` (nuevo); `tests/unit/` y `tests/integration/`; `requirements.lock`, `pyproject.toml`, `docker/Dockerfile` (solo si tree-sitter exige cambios de imagen); docs.

## Reglas que se mantienen
Falta de evidencia/capacidad/baseline ⇒ `inconclusive`/`unsupported`, nunca `pass`; hallazgos de análisis estático son `candidate_requires_review` salvo hecho determinista; `legal_conclusion=not_determined`; criterios los fija el operador (la tabla SDK→destino y las listas de rutas de derechos viven en la referencia); no se inventan IDs normativos; redactar antes de cualquier salida; artefactos examinados son datos no confiables (solo se parsean).

## Verificación

3. `docker compose up -d --build`, reconectar `/mcp`, y reejecutar M01–M12 con `evidence_set_id` sobre **al menos dos proyectos distintos**: el proyecto de ejemplo y una de las pilas sintéticas (de otro lenguaje y otro motor de base de datos). En el proyecto de ejemplo se esperan, como ejemplo: `UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE` (tabla `profiles`), `ERASURE_ORPHAN_RISK` (`lesion_cases.patient_id`), candidato de logging con el objeto completo en `train_use_case.py` e inventario de DTO de la API FastAPI.
3b. Prueba de genericidad: el test que busca nombres de proyectos/proveedores en `src/` pasa, y un proyecto en un lenguaje no reconocido devuelve `unsupported` con motivo, nunca `pass`.
4. `build-manifest.json`: 46 pruebas de aceptación con resultado real y sin `not_run_by_manifest`.
5. Revisión humana de los mapeos nuevos (`agent_proposed`/`proposed_extension`) antes de darlos por válidos.

## Riesgos y decisiones abiertas
- **Alcance:** es un trabajo grande; las fases 0–2 (Python + SQL + TS/Dart) dan el mayor retorno y se entregan primero.
- **Falsos positivos** en análisis estático: todo hallazgo es candidato con localizador y revisión humana; se prueba contra fixtures correctos.
- **Dependencia tree-sitter:** verificar compatibilidad con la imagen y fijar versión; si falla, el plan cae a un lector por expresiones regulares con límites declarados para los lenguajes sin AST.
- **Reglas fuera del SPEC (Fase 5)** no deben contarse como cobertura del SPEC ni aprobarse sin su revisión.
