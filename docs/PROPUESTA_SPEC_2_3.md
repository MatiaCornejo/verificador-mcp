> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Propuesta de extensión al SPEC (candidata a v2.3)

Reglas derivadas de la Ley 21.719 o de la propuesta, **fuera del SPEC v2.2**. No se edita `SPEC_AUTOMATIZACIONES.md`: esta propuesta la aprueban el operador y Legal. Cada regla lleva `extension` en su `RuleSpec`, declara su fundamento en los límites del reporte y mantiene revisión humana pendiente. Texto de la ley: `docs/normativa/`.

| Regla | Estado | Fundamento | Criterio técnico | Entradas del operador | Límite humano |
|---|---|---|---|---|---|
| `M05.PRIVILEGED_MFA_NOT_EVIDENCED` (G16) | **implementada** | F04.I03 y SPEC §30.3: MFA al personal privilegiado; art. 14 quáter | Cada rol de `M05.privileged_roles` tiene un caso `mfa_config` con `mfa_required = true`; sin caso ⇒ `inconclusive`; `false` ⇒ `fail` | `M05.privileged_roles` (proyecto) y casos `mfa_config` en `authz-cases.json` | Qué roles son privilegiados y si el método de MFA es adecuado |
| `M12.APPLICABILITY_RECORD_INCOMPLETE` (G13) | **implementada** | Propuesta cap. 3: registro de aplicabilidad (rol, población, categoría, decisión, aprobador); la duda es «pendiente», no «no aplica» | Cada supuesto consigna los campos de `M12.applicability_required_fields`; falta ⇒ `review_required` | `M12.applicability_required_fields` (organización) y `M12.assumptions` | El supuesto de aplicabilidad lo decide una persona |
| `M01.CHANGE_DECISION_MISSING` (G18) | **implementada** | Propuesta: campos y destinos nuevos con fin, dueño y decisión | Solo elementos marcados `change_status` `new`/`modified`: sin `decision_ref` ⇒ `review_required`; sin marca no se evalúa | `change_status` y `decision_ref` por campo o destino | Validez de la decisión |
| `M10.REGION_OUTSIDE_ALLOWED` (G12) | **implementada** | Propuesta: contrastar destinos con regiones permitidas; arts. 27 y siguientes (transferencia internacional) | Región del destino fuera de `M10.allowed_regions` ⇒ candidato a transferencia internacional | `M10.allowed_regions`; en `approved`: `support_access`, `subprocessors`, `replication_regions` | Si hay transferencia y su base |
| `M07.DEADLINE_CAUSE_ACTOR_MISSING` (G17) | **implementada** | F06.I03: suspensión, ampliación o rechazo con causal y actor autorizado | Caso `deadline` con `suspended`/`extended`/`rejected` sin `cause` o `actor_role` ⇒ `review_required`; rol fuera de `authorized_actor_roles` ⇒ `fail` | `M07.authorized_actor_roles` (organización) y casos `deadline` | Suficiencia de la causal |
| `M11.AT_REST_ENCRYPTION_NOT_EVIDENCED` | **implementada** | Art. 14 quinquies a): cifrado o seudonimización | Caso `data_store` con datos clasificados: `at_rest_protection` = `encryption`/`pseudonymization` con `evidence_ref` ⇒ `pass`; `none` ⇒ `fail`; sin declarar o sin evidencia ⇒ `review_required` | casos `data_store` en `crypto-cases.json` | Adecuación de la medida |
| `M08.BIOMETRIC_NOTICE_INCOMPLETE` | **implementada** | Art. 16 ter a–d | Caso `biometric_notice` sin `system`, `purpose`, `period` o `rights_channel` ⇒ `review_required` | casos `biometric_notice` en `consent-cases.json` | Contenido del aviso |
| `M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE` | **implementada** | Art. 15 bis | Destino con `role: processor` y `contract` sin objeto, duración, finalidad, tipo de datos, categorías de titulares o derechos/obligaciones, o con subencargados sin `subprocessor_authorization` ⇒ `review_required` | `M10.approved[].role`, `contract`, `subprocessors` | Suficiencia del contrato |
| `M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING` | **implementada** | Art. 8 bis: explicación, intervención humana, revisión | Caso `automated_decision` sin `explanation_channel`, `human_intervention`, `viewpoint_channel` o `review_request_channel` ⇒ `review_required` (complementa C23) | casos `automated_decision` en `m12-cases.json` | Autoridad efectiva de quien interviene |

Reglas: sin entradas del operador la regla no se evalúa (`optional`) o queda `inconclusive`; nunca se inventan umbrales ni listas. `mapping_state` de los puntos que las usan sigue `agent_proposed`.

## Reglas de metadatos que cierran brechas de predicado del SPEC §29
No nacen de la ley sino del texto de cada punto (`implementación` o `escenario`) del SPEC v2.2: expresan como regla una parte del predicado que antes no tenía ninguna. Comprueban que existan los metadatos que el SPEC nombra (o que el operador fija); nunca juzgan suficiencia. Todas son `optional` y llevan `extension`.

| Regla | Punto | Qué comprueba | Entradas |
|---|---|---|---|
| `M09.RETENTION_RULE_INCOMPLETE` | F05.I01 | La regla de retención aporta disparador, duración, acción y excepciones | `M09.retention` |
| `M09.EXCEPTION_DECISION_MISSING` | F05.I05 | Toda copia en excepción referencia decisión y revisión | caso `copy_state` con `exception_ref` y `review_ref` |
| `M08.NOTICE_METADATA_INCOMPLETE` | F03.I04 | El aviso consigna versión, fecha de publicación y responsable | caso `notice_link` |
| `M08.CATALOG_ENTRY_INCOMPLETE` | F01.I01 | Cada tratamiento consigna los campos que fija el operador | `M08.catalog_required_fields` |
| `M01.INVENTORY_METADATA_INCOMPLETE` | F03.I01 | Cada campo consigna origen, necesidad, destinatario, conservación (según el operador) | `M01.inventory_required_fields` |
| `M07.REQUEST_HISTORY_INCOMPLETE` | F06.I01 | El historial conserva decisiones y comunicaciones, cada evento con tipo, instante y actor | caso `request_history` |
| `M10.PROVIDER_OVERSIGHT_INCOMPLETE` | F08.I05 | Todo encargado consigna contacto y vías de incidentes y derechos | `M10.approved[]` con `role: processor` |
| `M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE` | F07.I01 | Cada señal tiene condición, origen y receptor | caso `incident_signal_definition` |
| `M12.CONTAINMENT_EVIDENCE_INCOMPLETE` | F07.I03 | La contención preserva antecedentes y registra actor e instante | caso `containment` |
| `M12.COMMUNICATION_RECORD_INCOMPLETE` | F07.I05 | Cada comunicación consigna destinatario, canal, instante y decisión | caso `communication_record` |
| `M12.SAST_EVIDENCE_INCOMPLETE` | F10.I04 | El reporte SAST aportado indica herramienta, versión, alcance y fecha | caso `build_report` con `report_type: sast` |

Dos brechas se cerraron sin regla nueva: F09.I02 usa `M12.MISSING_MEASURE_EVIDENCE` (medidas y pruebas vinculadas) y F10.I02 ya cubría la configuración de ramas y cuentas dentro de `M12.CHANGE_REVIEW_EVIDENCE_MISSING`.


## Reglas derivadas del texto de las secciones §14, §16 y §21 (cierre de brechas de validación, 2026-10-26)
El SPEC pide comprobar cosas para las que no había regla. Se añaden como extensión (fuera de las reglas nombradas por cada sección) y requieren aprobación de Legal. Nacieron de los expedientes `docs/validacion/`.

| Regla | Sección | Qué comprueba | Entradas |
|---|---|---|---|
| `M05.INSUFFICIENT_ROLE_ACCESS` | §14 «rol insuficiente» | Un rol sin permiso para la operación no la ejecuta ni produce efectos (mismo criterio de denegación sin efectos que `CROSS_SUBJECT_ACCESS`) | caso `insufficient_role` en `authz-cases.json` |
| `M07.IDENTITY_REVIEW_MISSING` | §16 «identidad/representación revisadas» | La solicitud tiene la identidad (y la representación, si aplica) revisadas; la validez es humana | caso `identity_review` en `rights-cases.json` |
| `M12.SENSITIVE_CATEGORY_NOT_ASSESSED` | §21 «salud, biometría, menores, geolocalización o perfilamiento» | Un supuesto de una categoría sensible (la lista la fija el operador) declarado no exigible va a revisión reforzada | `M12.sensitive_categories` + `category` del supuesto |

Cambios de comportamiento asociados (no son reglas nuevas): una observación omitida en la evidencia aportada produce `inconclusive` y no `passed`; un código 5xx no demuestra una denegación; los kinds `opposition` y `blocking` se evalúan como ejecución por fuente; claves de referencia nuevas y opcionales: `M06.policy.{kms_key_required,max_job_age_days,require_suppression_before_open,rpo_s}`, `M12.{measure_control_required,sensitive_categories}`.
