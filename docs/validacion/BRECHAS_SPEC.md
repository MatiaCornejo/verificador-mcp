# Brechas entre lo definido y lo implementado · 15 de diciembre de 2026

> Análisis de solo lectura contra SPEC_AUTOMATIZACIONES.md, el manual, la tesis y el catálogo. **Línea base del análisis:** manifiesto `artifacts/dev-GQs9efib` (59/136 reglas con par), anterior a P1/P2. **Tras P1/P2** (manifiesto `artifacts/dev-SdisM9Vr`): 111/136 reglas con par y 69/112 puntos con todas sus reglas probadas. Las brechas funcionales, de sondas, de controles y de decisión humana descritas abajo siguen vigentes. Ver [la campaña Linux](CAMPANA_LINUX.md).

> **Actualización tras el cierre técnico de la v1.0** (15 de diciembre de 2026, manifiesto `artifacts/dev-vn218HkX`):
> - **Pares de prueba:** 136/136 reglas con par y 112/112 puntos con todas sus reglas probadas. Quedan cerradas las secciones sobre reglas sin par y reglas que no podían quedar probadas.
> - **Pases vacuos:** los once detectados se corrigieron.
> - **Sondas sin el kind de su regla (B1.2):** las cinco reglas se declaran como evidencia aportada. Implementar esos kinds queda para la 1.1.
> - **Superficies del §38.2:** sus campos están completos.
> - **Pendiente:** el resto se aceptó como límite de la v1.0 o se planificó para la 1.1, la 1.2 o la 2.0 (ver [decisiones](../decisiones/README.md) y [plan](../../PLAN_DE_TRABAJO.md)). La revisión humana de los mapeos (Y05) continúa en [la hoja de revisión](REVISION_MAPEOS.md).

Reglas con par por control tras P1/P2: C01 5/7 · C02 4/6 · C03 3/5 · C04 3/3 · C05 7/9 · C06 7/7 · C07 4/6 · C08 8/11 · C09 6/12 · C10 2/5 · C11 19/22 · C12 33/36 · C13 5/5 · C14 3/5 · C15 7/7 · C16 10/10 · C17 9/11 · C18 10/12 · C19 6/8 · C20 3/4 · C21 2/4 · C22 3/6 · C23 4/5 · C24 4/6 · C25 3/4 · C26 5/5 · C27 4/4.

---

# Brechas entre lo definido y lo implementado y probado · Verificador MCP 1.0

15 de diciembre de 2026. Análisis de solo lectura. No se editó el proyecto ni se ejecutó Python en el anfitrión. Se usaron jq, grep y awk sobre fuentes y artefactos.

## 0. Fuentes y línea base

| Rol | Fuente |
|---|---|
| Lo definido | `SPEC_AUTOMATIZACIONES.md` v2.2 (§3, §7, §10–§21, §23–§26, §28–§32, §36–§41); `docs/fuentes/tesis/propuesta_07.tex` (tabla `tab:mcp_verificaciones`, l. 185–210); `catalogs/CATALOGO_VALIDACIONES_MCP.json` (27 `legal_controls`, 112 `points`, 9 `traceability_families`, 40 superficies); `docs/decisiones/README.md` |
| Antecedentes (no vigentes como requisito) | `docs/PLAN_REDUCCION_GAPS.md` (G1–G20, 24–25/10/2026), `docs/PROPUESTA_SPEC_2_3.md` (23 reglas de extensión pendientes de Legal) |
| Lo implementado y probado | `artifacts/dev-GQs9efib/build-manifest.json` (1.290 casos, 1 omitido); `artifacts/dev-CZqBLtya/validacion/CONSOLIDADO.md` y `M01..M12.md` (457 escenarios); `artifacts/entorno-20261214/reglas-linux.tsv`; código en `src/verificador_mcp/` |

Los escenarios que otros agentes están agregando a `tests/validation/scenarios_m*.py` no se consideraron. Todas las cifras corresponden a la línea base indicada.

## 1. Respuesta corta

**No, todavía no está todo cubierto.** Sin embargo, la cobertura funcional del SPEC por módulo es alta:

- Las 12 herramientas, `validate_priority_card`, `validate_control_traceability` y los 112 evaluadores de punto existen. Las 14 sondas están registradas y las 46 pruebas de aceptación T/X/Y tienen test etiquetado con resultado `pass`.
- Según los expedientes, se cumplen 109,5 de las 110 exigencias del SPEC por módulo. La única brecha de validación es M04-V30, de severidad mayor.
- El manifiesto mantiene `complete_delivery=false` por cuatro motivos reales:
  - 77 de 136 reglas no tienen par favorable/adverso.
  - Las 22 superficies móviles y de escritorio no tienen conector de dispositivo.
  - El mapeo punto→regla y control→regla sigue en `agent_proposed`.
  - Las sondas HTTP necesitan un objetivo de ensayo.
- Este análisis encontró brechas que los expedientes no puntúan:
  - Cinco reglas declaran una sonda registrada que no produce el `kind` que esas reglas necesitan.
  - C20 no tiene reglas de M07 ni de M12, y ninguna de sus 4 reglas tiene par.
  - C25 no tiene un predicado de elegibilidad.
  - Tres reglas no pueden quedar "probadas" con el criterio actual del manifiesto.
  - 21 subcriterios de propiedades I son `unsupported` por diseño (GAP).

El estado `required_not_implemented` de los 27 controles en el catálogo **no contradice** el manifiesto. El SPEC §29 y §38.2 establecen que el catálogo de origen conserva el estado "especificado" (`specified_not_implemented` / `required_not_implemented`) y que el estado real lo da un manifiesto aparte. El manifiesto lo calcula en `src/verificador_mcp/manifest.py:72-76` y nunca lee el campo del catálogo (manifest.py:1, "estado real, no el 'especificado' del catálogo"). Por eso los 27 controles figuran como `implemented_partially_tested`. C12 no es un caso especial en ese campo: los 27 tienen el mismo valor de origen.

## 2. Tabla por módulo

E = exigencias del SPEC del expediente (cubiertas/total; parcial = 0,5). Reglas = probadas con par/total (manifiesto). SPEC-nombradas = reglas citadas literalmente en §10–§21 que tienen par.

| Módulo | E (SPEC) | Reglas con par | Reglas nombradas en el SPEC con par | Brechas de validación | Brechas adicionales de este análisis |
|---|---|---|---|---|---|
| M01 | 9/9 | 5/10 | 2/4 (faltan MISSING_PURPOSE y MISSING_OWNER) | 0 | 2 reglas de extensión pendientes de Legal |
| M02 | 9/9 | 3/6 | 1/3 | 0 | SINK_UNAVAILABLE no puede tener par con el criterio actual |
| M03 | 8/8 | 2/5 | — (el §12 no nombra reglas) | 0 | R% 0 (todo es evidencia aportada); lista de seudonimización fija en el código |
| M04 | **7,5/8** (R4 parcial) | 3/6 | 2/5 | **1 mayor (M04-V30)** | No existe una sonda de autenticación; SALT_REUSE no está en point_map |
| M05 | 11/11 | 9/19 | 3/6 (faltan FIELD_OVEREXPOSURE, MASS_ASSIGNMENT y PURPOSE_BYPASS) | 0 | MATRIX_NOT_COVERED no puede tener par |
| M06 | 7/7 | 4/7 | 3/5 | 0 | — |
| M07 | 11/11 | 5/12 | 3/5 (faltan THIRD_PARTY_DATA_EXPOSED y UNSAFE_DELIVERY) | 0 | rights-probe no produce los kinds `rectification` ni `portability` |
| M08 | 9/9 | 4/15 | 2/4 (faltan DECISION_SCOPE_MISMATCH y PRECONDITION_NOT_ENFORCED) | 0 | consent-probe no produce `geolocation`; los tratamientos no se cruzan con el inventario M01 |
| M09 | 11/11 | 6/12 | 2/5 (faltan FALSE_COMPLETION, CONTROL_SUBJECT_AFFECTED y REACTIVATED_AFTER_RESTORE) | 0 | erasure-probe no produce `deferred_job` (DEFERRED_RESTRICTION) |
| M10 | 8/8 | 4/9 | 2/4 | 0 | egress-probe no produce `redirect`; UNREGISTERED_DESTINATION es `failed` en M10 y `review_required` en M01 |
| M11 | 8/8 | 4/10 | 4/6 | 0 | Detectores de secretos fijos en el código; `M11.endpoints` sin activar |
| M12 | 11/11 | 10/25 | 4/4 | 0 | BUILD_TOOL_METADATA_MISSING no puede tener par; `assessments.json` no está vinculado a la revisión ni al alcance; 7 reglas de extensión |
| **Total** | **109,5/110** | **59/136** | **28/51** (más 2/5 de M03) | **1** | ver §3 |

Advertencia sobre E%: las exigencias R* las formuló el autor de los escenarios (`scripts/gen_validacion.py`) a partir de cada sección del SPEC. Las secciones transversales §23 (adaptadores), §36–§41 (cobertura obligatoria) y §30 (familias) solo se contrastan cuando un R* las cita. Un E% de 100 % significa "conforme en lo examinado", no "todo el SPEC".

## 3. Brechas por categoría

Severidad: **crítica** = aprueba un defecto que el SPEC exige detectar; **mayor** = falta una capacidad obligatoria o la cobertura se sobreestima; **menor** = inconsistencia, trazabilidad o documentación. Ninguna brecha encontrada es crítica: no hay pases indebidos (CONSOLIDADO §1).

Tipos de cierre: **P** = solo pruebas; **F** = ampliación funcional; **H** = decisión humana; **L** = límite deliberado (no es brecha).

### Categoría 1. Requisitos por módulo sin implementar o implementados en parte

| Id | Qué exige la fuente | Qué hace hoy | Sev. | Cierre |
|---|---|---|---|---|
| B1.1 M04-R4 / M04-V30 | SPEC §13 ¶2: "En ensayo, dos usuarios con la misma contraseña sintética deben usar sales distintas y **autenticar** según lo previsto". Tesis M04: "sal única" | `checks/m04_passwords.py:138-140`: en `isolated_test` emite `M04.SALT_REUSE` `not_executed`. Detecta sal repetida solo sobre `credentials.json` aportado (M04-V27/V28). No existe una sonda de autenticación entre las 14 registradas (`probes/__init__.py`) | mayor | F (sonda `auth-probe` o kind `login` en una sonda HTTP) |
| B1.2 Sondas que no producen el kind de su regla | SPEC §23: cada sonda declara las acciones que ejecuta; §36.2: un requisito dinámico no se satisface con un JSON que dice «pasó» | `probes/registry.py:27-37` registra estos kinds: rights-probe sin `rectification`/`portability`; consent-probe sin `geolocation`; erasure-probe sin `deferred_job`; egress-probe sin `redirect`. `probes/http_cases.py:282-283` rechaza un kind que la sonda no produce. En consecuencia, `M07.RECTIFICATION_OVERWRITTEN`, `M07.PORTABILITY_INCOMPLETE`, `M08.GEOLOCATION_EXCEEDS_PURPOSE`, `M09.DEFERRED_RESTRICTION` y `M10.REDIRECT_TO_FOREIGN_DESTINATION` solo pueden evaluar evidencia aportada, aunque el manifiesto (`manifest.py:57`) indica `probe_available=true`. Los expedientes las clasifican como "aportada, sonda disponible" y CONSOLIDADO §8 afirma que "todas las sondas que declaran las reglas están registradas" | mayor | F (añadir los kinds a las sondas, o quitar `probe_id` y declarar el límite) |
| B1.3 Subcriterios GAP en las propiedades I | SPEC §29: "Un JSON que enumera aserciones sin código evaluador no satisface el SPEC"; §36: implementar toda la parte automática | `point_eval.py:66,74`: 21 subcriterios sin regla devuelven `unsupported` e impiden el `pass` del punto. Son F01.I05 (versión del cambio de finalidad), F02.I03 (transacción estado/publicación), F02.I05 (caché vigente), F02.I06 (canal de retiro), F03.I03 (cuentas preexistentes), F04.I02 (soporte/batch/servicios internos), F04.I03 (separación de identidades), F04.I05 (rutas de migración), F04.I06 (correlación y alertas), F04.I07 (exposición y parches), F05.I04 (intentos y destinos), F05.I06 (ciclo de copias), F06.I02 (representación no aprobada), F06.I04 (rectificación sin reposición), F08.I02 (captura opcional deshabilitada), F08.I04 (efecto preventivo), F09.I03 (copias por perfil), F09.I04 (permiso OS separado), F09.I05 (precisión, frecuencia y segundo plano), F10.I01 (dependencias y versión normativa), F10.I07 (ejecución bajo demanda) | mayor (en conjunto) | F (regla nueva por subcriterio) o H (declararlo humano) |
| B1.4 Subcriterios PARTIAL en los escenarios P | SPEC §29 paso 7: un caso cubre un punto solo si contiene todas sus aserciones | `point_eval.py:67`: 22 subcriterios `not_covered` que se declaran sin bloquear el resultado. Entre ellos están F10.P03 «dependencia vulnerable detectada», F04.P01 «operaciones anidadas y masivas», F08.P03 «cuenta de integración no ejecuta operación ajena» y F09.P02 «permiso rechazado respetado». Hay incoherencia: F10.P03 figura `rules_implemented_tested` en el manifiesto | menor | F/P |
| B1.5 M08 frente a M01 | SPEC §17 ¶2 («correspondencia de aplicación, tratamiento…»), §26 (cadena C→M→evidencia); tesis F01 | Expediente M08, observación: `reference.M08.treatments` no se cruza con el inventario M01 | menor | F |
| B1.6 M11, detectores declarados | SPEC §20 ¶2: «Buscar secretos por detectores declarados» | Expediente M11: hay 4 detectores fijos en el código (clave privada, AWS, JWT, `clave = "valor"`) y no existe un registro configurable | menor | F o H (aceptar la lista fija como "declarada") |
| B1.7 M03, reglas declaradas | SPEC §12 ¶2: «Detectar identificadores mediante reglas declaradas» | Expediente M03: las transformaciones de seudonimización y los dominios sintéticos están fijados en el código | menor | F o H |
| B1.8 M12, evidencia sin vincular | SPEC §24: «evidencia … de otra versión deja la conclusión afectada pendiente»; T17 | Expediente M12: `assessments.json` no tiene plantilla en `get_evidence_template` y no se vincula a `artifact_revision`/`scope_id` (a diferencia de `evidence-cases/1`) | mayor (por confirmar con un escenario de revisión distinta) | F + P |
| B1.9 UNREGISTERED_DESTINATION | Principio del proyecto: un hallazgo estático es candidato a revisión | M01 emite `review_required` y M10 emite `failed` para la misma observación (expediente M10) | menor | H (decidir) + F |
| B1.10 Adaptadores de código nivel 3 | SPEC §36 (no un único lenguaje), §38.1 (no se exigen todos los frameworks); PLAN_REDUCCION_GAPS fase 2 | Hay packs de python, js/ts, dart, go, java, kotlin, php y manifiestos (`readers/code/`). Faltan Swift, C#, Ruby y Rust; el código nativo de iOS y de .NET queda `unsupported` | menor | F |
| B1.11 Sondas reales de build y TLS | SPEC §25: «la integración de una sonda debe incluir un target sintético real o fixture verificable» | sbom-syft y sca-grype solo se prueban con dobles sintéticos (`tests/unit/test_build_probes.py`). Los escenarios M12 usan evidencia aportada. `M11.endpoints` está pendiente de autorización (PLAN_REDUCCION_GAPS fase 6). tls-handshake sí usa un servidor TLS local (M11-V30..V36) | menor | P (con binarios fijados) + H (autorización) |
| B1.12 Defectos y notas menores | — | `M07.INCOMPLETE_RIGHT_EXECUTION`: la rama `inconclusive` es inalcanzable (expediente M07). Notas que parecen obsoletas frente al código actual: plantillas M07 (`evidence_templates.py:62-64` ya asigna la regla correcta) y vocabulario de excepción M09 (`m09_erasure.py:88,199` acepta ambos estados). El expediente M12 dice «24 reglas» y el manifiesto tiene 25 | menor | P/documentación |
| B1.13 Remediación (fuera del SPEC 2.2) | CLAUDE.md, flujo 4–5 | `capabilities.py:61` y `docs/remediacion-ESTADO.md`: la correlación de `verify_remediation` se limita a M04.FAST_HASH (más canarios M02 y símbolos Python, `remediation/workflow.py:366`). Hay una guía piloto y 135 borradores sin revisión editorial | menor (no es requisito del SPEC) | F/H |

### Categoría 2. Controles C01–C27

Estado según el manifiesto: los 27 están en `implemented_partially_tested`. La regla de cálculo (`manifest.py:74`) exige que estén probadas **todas las reglas de todos los módulos** del control, no solo las reglas mapeadas. Por eso C27 aparece parcial aunque sus 4 reglas mapeadas tienen par. La tabla agrega la medida por reglas mapeadas (`control_map.py`).

| Control | Módulos (catálogo) | Reglas mapeadas con par | Reglas propias (CONSOLIDADO §5) | Parte técnica que falta | Residual humano (no es brecha) |
|---|---|---|---|---|---|
| C01 | M01, M08 | 4/7 | 71 % | pares de FIELD_REMOVED, FIELD_TYPE_CHANGED y DECISION_SCOPE_MISMATCH; B1.5 | Clasificación contextual y alcance jurídico |
| C02 | M05, M08 | 3/6 | 67 % | pares de PURPOSE_BYPASS y PRECONDITION_NOT_ENFORCED (sonda) | Validez del fundamento y compatibilidad |
| C03 | M05, M08, M09 | 2/5 | 60 % | **ninguna regla M05 mapeada** (el §40 exige comprobar usos dependientes); pares de CONSENT_PROPAGATION, DEFERRED_REVALIDATION y CONSENT_EVENT_FIELDS; F02.I03/I05/I06 GAP | Validez del consentimiento |
| C04 | M01, M08 | 1/3 | 100 % | pares de MISSING_PURPOSE y NOTICE_VERSION_MISMATCH | Suficiencia del aviso |
| C05 | M01, M02, M05, M08 | 5/9 | 89 % | pares de FIELD_OVEREXPOSURE, MASS_ASSIGNMENT y DEFAULTS_PERMISSIVE; F03.I03 GAP | Necesidad y proporcionalidad |
| C06 | M06, M09 | 6/7 | 43 % | par de BACKUP_POLICY_MISMATCH; F05.I06 GAP | Plazo legal y anonimización |
| C07 | M07, M09 | 4/6 | 67 % | RECTIFICATION_OVERWRITTEN sin kind de sonda (B1.2); F06.I04 GAP | Procedencia de la rectificación |
| C08 | M05, M07 | 8/11 | 91 % | pares de THIRD_PARTY_DATA_EXPOSED, UNSAFE_DELIVERY y MATRIX_NOT_COVERED (B6.2) | Proporcionalidad de identidad |
| C09 | M05, M07, M09 | 6/12 | 75 % | 5 reglas erasure-probe y PURPOSE_BYPASS sin par | Causales y excepciones |
| C10 | M05, M07 | 2/5 | 80 % | PORTABILITY_INCOMPLETE sin kind de sonda (B1.2); pares de M07 | Aplicabilidad de la portabilidad |
| C11 | M02, M04, M05, M11 | 13/22 | 73 % | 9 pares; F04.I03 GAP | Mínimo privilegio |
| C12 | M01–M06, M11, M12 | 19/36 | 53 % | 17 pares; M04-V30. El vínculo C12–M03 está **aprobado** (docs/decisiones). El §40 del SPEC todavía no lista M03 para C12 | Adecuación al riesgo |
| C13 | M02, M06, M11, M12 | 3/5 | 80 % | pares de REVOKED_CREDENTIAL_VALID e INCIDENT_RECORD_INCOMPLETE; F04.I06 GAP | Decisión de comunicar |
| C14 | M05, M08, M10 | 2/5 | 100 % | pares de PURPOSE_BYPASS, PRECONDITION y DESTINATION_SCOPE | Validez de la cesión |
| C15 | M01, M09, M10, M11 | 5/7 | 71 % | pares de CONFIG_ACTIVE_AFTER_EXIT y DESTINATION_SCOPE; F08.I04 GAP | Contratos e instrucciones |
| C16 | M08, M12 | 6/10 | 0 % (M+gate) | 4 pares de metadatos | Procedencia y suficiencia de la EIPD |
| C17 | M01, M02, M05, M08, M10 | 8/11 | 73 % | 3 pares | Clasificación jurídica |
| C18 | M02, M05, M06, M08, M09, M10 | 9/12 | 67 % | 3 pares | Restricciones sectoriales |
| C19 | M01, M02, M05, M09, M11 | 5/8 | 88 % | pares de BIOMETRIC_CONTROL_FAILED y CIPHERTEXT_TAMPER | Fundamento biométrico |
| **C20** | M05, **M07**, M08, **M12** | **0/4** | 25 % | **ninguna regla M07 ni M12 mapeada**, aunque el §40 exige verificar edad y representación «en accesos/entregas». Ninguna de las 4 reglas (AGE_RULE_VIOLATED, DEFAULTS_PERMISSIVE, SPECIAL_PROFILE_INHERITED, PRECONDITION) tiene par; F09.I04 GAP | Umbrales y excepciones jurídicas |
| C21 | M05, M08, M10 | 2/4 | 100 % | pares de FIELD_OVEREXPOSURE y PURPOSE_BYPASS | Licitud de la investigación |
| C22 | M01, M02, M05, M08, M10 | 3/6 | 83 % | GEOLOCATION_EXCEEDS_PURPOSE sin kind de sonda (B1.2); F09.I05 GAP | Necesidad de la geolocalización |
| C23 | M01, M05, M07, M12 | 3/5 | 80 % | par de MODEL_VERSION_UNTRACEABLE; la regla de extensión AUTOMATED_DECISION_SAFEGUARDS no está mapeada a C23 | Autoridad real de intervención |
| C24 | M01, M08, M10 | 2/6 | 83 % | REDIRECT sin kind de sonda (B1.2); pares de UNKNOWN_PROCESSING_LOCATION y DESTINATION_SCOPE; REGION_OUTSIDE_ALLOWED (extensión) sin mapear | Mecanismo de transferencia |
| **C25** | M05, M07, M08, M09 | 3/4 | 50 % | El §37 exige verificar «reglas aportadas de elegibilidad, plazos y actualización de datos económicos». No hay ninguna regla específica de elegibilidad; solo se usan reglas genéricas (CROSS_SUBJECT_ACCESS, RECTIFICATION_OVERWRITTEN, PURPOSE_REFERENCE_MISSING y RETENTION_BOUNDARY) | Régimen y causal |
| C26 | M05, M08, M12 | 2/5 | 0 % (M) | pares de DEFAULTS_PERMISSIVE, SPECIAL_PROFILE_INHERITED y DECISION_SCOPE. La consulta por función del perfil público se aproxima con SPECIAL_PROFILE_INHERITED | Competencia legal |
| C27 | M01, M08, M12 | **4/4** | 25 % | Ninguna técnica por par; sigue parcial por el criterio de módulo completo | Adopción del modelo y certificación |

Brechas de esta categoría:

| Id | Detalle | Sev. | Cierre |
|---|---|---|---|
| B2.1 C20 | Falta cubrir M07 y M12; ninguna regla con par | mayor | F (mapear o crear reglas de representación y menores) + P |
| B2.2 C25 | Falta un predicado de elegibilidad y actualización de datos económicos (§37) | mayor | F, o H si se decide que las reglas genéricas bastan |
| B2.3 C03 | Falta aporte de M05 (usos dependientes) | menor | F/H |
| B2.4 Mapeo C→regla `agent_proposed` (`control_map.py:1-4`) | Y01/Y05 aprobados por test, pero sin validación humana del mapeo | mayor | H |
| B2.5 Criterio de estado del control | `manifest.py:74` usa módulos completos; ningún control puede llegar a `implemented_tested` mientras algún módulo tenga una regla sin par, aunque esa regla no le corresponda | menor (medición) | H (definir) + F |
| B2.6 §40 frente al catálogo en C12 | El catálogo incluye M03 (aprobado) y la tabla del SPEC §40 no | menor | documentación |
| B2.7 `required_not_implemented` en el catálogo | Es un estado de origen por diseño (§38.2); no es brecha | — | L |

### Categoría 3. Fichas F01–F10 y 112 puntos

| Ficha | Puntos | Todas sus reglas con par | Sin inspección estática (heurística) | Con alguna regla propia (CONSOLIDADO §6) |
|---|---|---|---|---|
| F01 | 9 | 0 | 6 | 9 |
| F02 | 11 | 3 | 10 | 10 |
| F03 | 10 | 1 | 5 | 8 |
| F04 | 12 | 3 | 8 | 12 |
| F05 | 12 | 5 | 10 | 9 |
| F06 | 11 | 2 | 10 | 11 |
| F07 | 11 | 3 | 7 | 3 |
| F08 | 11 | 1 | 5 | 11 |
| F09 | 12 | 2 | 9 | 8 |
| F10 | 13 | 7 | 8 | 6 |
| **Total** | **112** | **27** (9 I + 18 P) | **78** (37 I + 41 P) | 87 |

| Id | Detalle | Sev. | Cierre |
|---|---|---|---|
| B3.1 | 85 puntos con alguna regla sin par. Se cierran al cerrar los pares de la categoría 6 | mayor | P |
| B3.2 | 112/112 puntos en `mapping_state=agent_proposed` y `requirement_coverage=partial`, ambos fijados en el código (`manifest.py:93-94`, `capabilities.py:42`). El SPEC §29 muestra `project_mapping` como estado validado. El mapeo requiere revisión humana | mayor | H |
| B3.3 | `no_static_inspection` en 78 puntos. En los 41 puntos P (escenarios dinámicos) no es una brecha. La heurística `rule_kind` (`manifest.py:29-37`) clasifica como «evidence» toda regla con una entrada `.json`, por ejemplo M04 sobre `credentials.json` aunque también lee código: F04.I05 aparece sin inspección estática pese a que M04 inspecciona código. La cifra de 37 propiedades I es un máximo | menor (medición) | F (heurística) |
| B3.4 | 21 subcriterios GAP y 22 PARTIAL (ver B1.3 y B1.4) | — | — |
| B3.5 | 7 puntos tienen automatización solo `S`, `M` o `SM` (F01.I02, F02.I03, F07.I03, F07.I04, F07.P03, F07.P05, F10.I07). Su parte humana es por diseño | — | L |

### Categoría 4. Sondas activas y superficies nativas

| Id | Detalle | Sev. | Cierre |
|---|---|---|---|
| B4.1 | 20 reglas sin par dependen de una sonda HTTP: authz-probe 3, rights-probe 5, erasure-probe 5, consent-probe 3, crypto-probe 2, egress-probe 1 y precondition-probe 1. A eso se suma M12.BUILD_TOOL_METADATA_MISSING con sbom-syft. Las sondas existen; faltan escenarios vivos contra la aplicación sintética local, como los que ya existen en M05-V46..V52 y M09-V38..V40 | mayor | P (con objetivo sintético) |
| B4.2 | 5 reglas con sonda declarada cuyo kind no se produce (B1.2) | mayor | F |
| B4.3 | No hay sonda de autenticación para M04 (B1.1) | mayor | F |
| B4.4 | Las 22 superficies móviles y de escritorio no tienen conector de dispositivo: 5 `static_manifest_inspection_only` (MOB03, MOB07, MOB11, DSK06, DSK07) y 17 `provided_evidence_only_no_device_connector`. El SPEC §23 y §38.1 permiten declararlo como límite, pero §38.1 exige «capacidades previstas … implementadas con contratos, evaluadores y pruebas» y §36.2 no acepta una entrega final que carezca de ellas. Y02 y Y04 pasan como contrato | mayor | F (conector o lector nativo adicional) o H (aceptar el límite para 1.0) |
| B4.5 | El manifiesto deja vacíos `assertion_ids` y `fixture_case_ids` en las **40** superficies (`manifest.py:121` usa `rule_ids`, que las superficies no tienen). El SPEC §38.2 los exige por entrada. Además faltan `standard_refs` en checks, controles y puntos, y `executor_id`/`adapter_ids` en controles, puntos y superficies | menor | F (manifiesto) |

### Categoría 5. Pruebas de aceptación T01–T20, X01–X16 y Y01–Y10

Las 46 tienen test etiquetado y resultado `pass` en `dev-GQs9efib` (T05 tiene 4 tests; X03, 3; varias, 1). **No hay brecha.** Salvedades:

- El manifiesto asocia un test a un ID por su nombre (`manifest.py:106`, `junit_evidence`). La suficiencia de cada test no se auditó.
- El SPEC §26 exige además «validación efectiva para todos los criterios automatizables … y sus cuatro perfiles», y eso sigue abierto (categorías 3, 4 y 6).

### Categoría 6. Cobertura de pruebas por regla

Línea base: 59 de 136 reglas con par y 77 sin par (idéntico a Windows). Hay 74 sin favorable, 2 sin adverso y 1 «otro».

| Módulo | Reglas sin par (los corchetes indican la sonda) |
|---|---|
| M01 | MISSING_PURPOSE, MISSING_OWNER, INVENTORY_METADATA_INCOMPLETE, FIELD_REMOVED, FIELD_TYPE_CHANGED |
| M02 | AMBIGUOUS_PATTERN, PII_IN_LOG, SINK_UNAVAILABLE |
| M03 | PROVENANCE_UNKNOWN, PRODUCTION_COPY_UNAUTHORIZED, PSEUDONYM_AS_ANONYMOUS |
| M04 | PLAINTEXT_PASSWORD, REVERSIBLE_PASSWORD, UNKNOWN_CREDENTIAL_FORMAT |
| M05 | FIELD_OVEREXPOSURE [authz], MASS_ASSIGNMENT [authz], PURPOSE_BYPASS [authz], MATRIX_NOT_COVERED, DEFAULTS_PERMISSIVE, SPECIAL_PROFILE_INHERITED, BIOMETRIC_CONTROL_FAILED, AGE_RULE_VIOLATED, PRIVILEGED_MFA_NOT_EVIDENCED, UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE |
| M06 | EXCESSIVE_BACKUP_ACCESS, BACKUP_POLICY_MISMATCH, RECOVERY_DIFF |
| M07 | THIRD_PARTY_DATA_EXPOSED [rights], UNSAFE_DELIVERY [rights], REQUEST_HISTORY_INCOMPLETE, DEADLINE_CAUSE_ACTOR_MISSING, RECTIFICATION_OVERWRITTEN [rights*], PORTABILITY_INCOMPLETE [rights*], RIGHT_NOT_IDEMPOTENT [rights] |
| M08 | DECISION_SCOPE_MISMATCH, DECISION_METADATA_INCOMPLETE, PRECONDITION_NOT_ENFORCED [precondition], GEOLOCATION_EXCEEDS_PURPOSE [consent*], CONSENT_PROPAGATION [consent], CONSENT_EVENT_FIELDS, DEFERRED_REVALIDATION [consent], NOTICE_METADATA_INCOMPLETE, CATALOG_ENTRY_INCOMPLETE, BIOMETRIC_NOTICE_INCOMPLETE, NOTICE_VERSION_MISMATCH |
| M09 | EXCEPTION_DECISION_MISSING, FALSE_COMPLETION [erasure], CONTROL_SUBJECT_AFFECTED [erasure], REACTIVATED_AFTER_RESTORE [erasure], POSITIVE_CONTROL [erasure], ERASURE_NOT_IDEMPOTENT [erasure] |
| M10 | DESTINATION_SCOPE_MISMATCH, UNKNOWN_PROCESSING_LOCATION, REGION_OUTSIDE_ALLOWED, CONFIG_ACTIVE_AFTER_EXIT, REDIRECT_TO_FOREIGN_DESTINATION [egress*] |
| M11 | AT_REST_ENCRYPTION_NOT_EVIDENCED, DECRYPTION_PERMISSION_EXCESSIVE [crypto], CIPHERTEXT_TAMPER_ACCEPTED [crypto], CLEARTEXT_OR_INSECURE_CLIENT, REVOKED_CREDENTIAL_VALID, ENVIRONMENT_CREDENTIALS_SHARED |
| M12 | ASSESSMENT_METADATA_INCOMPLETE, APPLICABILITY_RECORD_INCOMPLETE, SENSITIVE_CATEGORY_NOT_ASSESSED, INCIDENT_RECORD_INCOMPLETE, MODEL_VERSION_UNTRACEABLE, AUTOMATED_DECISION_SAFEGUARDS_MISSING, SAST_EVIDENCE_INCOMPLETE, INCIDENT_SIGNAL_DEFINITION_INCOMPLETE, CONTAINMENT_EVIDENCE_INCOMPLETE, COMMUNICATION_RECORD_INCOMPLETE, BUILD_TOOL_METADATA_MISSING [sbom-syft], CHANGE_REVIEW_EVIDENCE_MISSING, FINDING_RETEST_UNLINKED, ROLLBACK_EVIDENCE_INCOMPLETE, REPEATABILITY_UNDOCUMENTED |

\* La sonda no produce el kind de la regla (B1.2): su par solo puede salir de evidencia aportada.

| Id | Detalle | Sev. | Cierre |
|---|---|---|---|
| B6.1 | 57 reglas estáticas o de evidencia (P1/P2 en curso) y 20 con sonda (P3) | mayor | P |
| B6.2 | **3 reglas no pueden quedar probadas con el criterio actual.** `manifest.py:51-52` exige `passed` y además `failed` o `review_required`. `M02.SINK_UNAVAILABLE` (`m02_observability.py:113-150`) y `M05.MATRIX_NOT_COVERED` (`m05_authorization.py:168-181`) solo emiten `passed`/`inconclusive`. `M12.BUILD_TOOL_METADATA_MISSING` (`m12_documents.py:388`) tampoco tiene una rama adversa distinta de `inconclusive`. En estas reglas el resultado adverso correcto según el SPEC (§11: «No respuesta de un sink: cobertura incompleta») es `inconclusive`. Los agentes de P1/P2 no pueden cerrarlas solo con escenarios | mayor | H (aceptar `inconclusive` como resultado adverso en las reglas de cobertura) + F (manifiesto) |
| B6.3 | 23 de las 51 reglas nombradas en el SPEC no tienen par. Deben priorizarse: M05 FIELD_OVEREXPOSURE, MASS_ASSIGNMENT y PURPOSE_BYPASS; M09 FALSE_COMPLETION, CONTROL_SUBJECT_AFFECTED y REACTIVATED_AFTER_RESTORE; M08 PRECONDITION_NOT_ENFORCED y DECISION_SCOPE_MISMATCH; M07 THIRD_PARTY_DATA_EXPOSED y UNSAFE_DELIVERY; M10 DESTINATION_SCOPE_MISMATCH y UNKNOWN_PROCESSING_LOCATION; M11 DECRYPTION_PERMISSION_EXCESSIVE y CIPHERTEXT_TAMPER_ACCEPTED; M04 PLAINTEXT, REVERSIBLE y UNKNOWN_FORMAT; M06 EXCESSIVE_BACKUP_ACCESS y BACKUP_POLICY_MISMATCH; M02 AMBIGUOUS_PATTERN y SINK_UNAVAILABLE; M01 MISSING_PURPOSE y MISSING_OWNER | mayor | P |
| B6.4 | En muchas reglas estáticas el código ya emite `passed` de forma genérica (por ejemplo, `m01_inventory.py:215-217` y `m04_passwords.py:365-367`). Al escenario solo le falta registrar la aserción favorable (`rule_assertion`) | — | P (cierre barato) |

### Categoría 7. Límites deliberados que no son brecha

| Límite | Fuente |
|---|---|
| `legal_conclusion = not_determined` siempre; no emite «cumple la Ley 21.719» ni porcentajes globales | SPEC §24, §37; tesis §MCP |
| La parte humana de los 27 controles (columna «Residual humano») y la de los 112 puntos (`human_residual`) | SPEC §36.1 (cuarta fila), §40 |
| C16 y C26 con 0 % de reglas propias: son de modo M / M+gate y por diseño se basan en expedientes aportados | SPEC §17, §21, catálogo `source_method_effort` |
| `provided_review_verified` nunca se produce (`contracts.py:94`); se usa `provided_review_unverified` porque el perfil no tiene un mecanismo confiable | SPEC §28.1 |
| No administra consentimientos, derechos, supresiones, EIPD ni incidentes; no envía comunicaciones; no autoriza despliegues; no construye CI/CD | SPEC §3, §26; T20 |
| Las sondas solo actúan con `test_targets` y `probe_cases` autorizados. Sin ellos el resultado es `not_executed` o `TARGET_ACCESS_MISSING`, lo que no es falta de implementación. Tampoco consulta bases productivas activas | SPEC §36.1 (segunda fila), Y06 |
| `not_applicable_documented` no elimina el soporte | SPEC §36.1, Y07 |
| Las 23 reglas de extensión (fuera del SPEC 2.2, `PROPUESTA_SPEC_2_3.md`) esperan aprobación de Legal. **No cuentan** como cobertura del SPEC; su aprobación es una decisión humana pendiente, no una brecha técnica | PLAN_REDUCCION_GAPS, riesgos |
| Valores de `org-baseline` (retención, geolocalización) y umbrales: los fija el operador, no el MCP | PLAN_REDUCCION_GAPS G11 |
| ISO: no se redistribuye el texto. 37 de 59 numerales ISO 27002 no están en el documento ISO del proyecto (limitación de fuente). Las familias TR01–TR09 tienen `mapping_validation=requires_human_justification`. Las 9 referencias exactas están en `project_reference_to_cotejar` | SPEC §31.1–§31.3; catálogo |
| El análisis de código es por patrones: la ausencia de hallazgos no prueba conformidad | CONSOLIDADO §8 |
| No se exige soportar todos los frameworks ni fingir un dispositivo | SPEC §38.1 |

## 4. Recuento

| Categoría | Brechas | P | F | H | L |
|---|---|---|---|---|---|
| 1 Requisitos por módulo | 13 (B1.1–B1.13) | 2 | 10 | 4 (alternativa o complemento) | — |
| 2 Controles | 6 (más 1 L) | 0 | 3 | 4 | 1 |
| 3 Fichas y puntos | 3 (más 2 remisiones o L) | 1 | 1 | 1 | 1 |
| 4 Sondas y superficies | 5 | 1 | 4 | 1 | — |
| 5 Aceptación | 0 | — | — | — | — |
| 6 Pares por regla | 3 (más 1 nota) | 3 | 1 | 1 | — |
| 7 Límites deliberados | 0 (11 límites) | — | — | — | 11 |

Por severidad: 0 críticas, 15 mayores (B1.1, B1.2, B1.3, B1.8, B2.1, B2.2, B2.4, B3.1, B3.2, B4.1, B4.2, B4.3, B4.4, B6.1/B6.3 como bloque y B6.2) y alrededor de 14 menores. Algunas brechas aparecen en varias categorías (B1.2 = B4.2; B1.1 = B4.3); las columnas de cierre admiten más de un tipo.

## 5. Diez brechas prioritarias con propuesta de cierre

1. **B6.3 / B6.1: reglas nombradas en el SPEC sin par (23) y resto de los 77 pares.** Priorizar los escenarios favorables de M05, M09, M08 y M07 (núcleo de C08, C09 y C02). En las reglas estáticas basta registrar la aserción `passed` que el código ya emite (B6.4). Tipo P.
2. **B6.2: tres reglas que no pueden quedar probadas** (SINK_UNAVAILABLE, MATRIX_NOT_COVERED y BUILD_TOOL_METADATA_MISSING). Decidir si `inconclusive` cuenta como resultado adverso en las reglas de cobertura y ajustar `manifest.py:51-52`. Sin esa decisión los 77 pares nunca llegan a 0. Tipo H y F.
3. **B1.2 / B4.2: sondas que no producen el kind de su regla** (5 reglas). Añadir `rectification`/`portability` a rights-probe, `geolocation` a consent-probe, `deferred_job` a erasure-probe y `redirect` a egress-probe, con escenarios vivos. Otra opción es quitar `probe_id` y corregir CONSOLIDADO §8 y `probe_available`. Tipo F.
4. **B1.1: M04-V30, la autenticación real en `isolated_test`.** Crear una sonda de login sintético (dos usuarios con la misma contraseña) dentro del marco HTTP existente. Tipo F.
5. **B4.1: 20 reglas con sonda sin par.** Escenarios vivos contra la aplicación sintética local, siguiendo el patrón de M05-V46..V52, M09-V38..V40 y M11-V39..V41. Tipo P.
6. **B2.1: C20.** Mapear reglas de M07 (IDENTITY_REVIEW_MISSING para la representación, entregas) y de M12 (supuestos de menores/SENSITIVE_CATEGORY) o crear una regla de representación de menores; añadir los pares de AGE_RULE_VIOLATED y relacionadas. Tipo F y P.
7. **B2.4 / B3.2: el mapeo `agent_proposed` de 27 controles y 112 puntos.** Revisión humana por ficha, pasando a `project_mapping` en los aprobados (SPEC §29). Es requisito para quitar uno de los motivos de `complete_delivery=false`. Tipo H.
8. **B4.4: las 22 superficies móviles y de escritorio sin conector.** Decidir si la versión 1.0 acepta el límite declarado o si se programa un conector (adb/emulador, ejecución aislada en el sistema de escritorio) o lectores nativos adicionales (Info.plist, entitlements, Electron). Tipo H y F.
9. **B1.3: 21 subcriterios GAP en las propiedades I.** Para cada uno, decidir si se crea una regla (por ejemplo, F04.I05 «rutas de migración» ya tiene la base de M04-V31; F02.I05 «caché vigente») o si se reclasifica como humano. Tipo F y H.
10. **B2.2: C25.** Crear un predicado de elegibilidad y actualización de datos económicos contra reglas aportadas, o documentar la decisión de que RETENTION_BOUNDARY y RECTIFICATION bastan. Agregar B1.8 (vincular `assessments.json` a revisión y alcance) en el mismo lote de M12. Tipo F o H.

## 6. Lo que no se pudo determinar

- No se auditó la suficiencia sustantiva de cada test T/X/Y; solo su existencia y resultado.
- No se confirmó en ejecución si las notas «obsoletas» de los expedientes M07 y M09 siguen ocurriendo (B1.12): el código revisado sugiere que no, pero haría falta un escenario.
- No se determinó si M12 detecta `assessments.json` de otra revisión por otra vía (B1.8 queda «por confirmar»).
- La clasificación de reglas como estáticas o de evidencia en el manifiesto es heurística; la cifra de propiedades I sin inspección estática (37) es un máximo.
- No se contrastó la tesis completa (fichas F01–F10 en detalle) contra los 112 `technical_predicate`. El catálogo declara conservar el texto de origen y la revisión se limitó a la tabla M01–M12 de la tesis.
