> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

> **Estado histórico de Remediación** · [Segunda entrega experimental](remediacion-ESTADO.md) · [Pruebas](remediacion-PRUEBAS.md). El diseño original que sigue se conserva como referencia histórica.

# Especificación técnica de remediación y reverificación de verificador-mcp

**Remediación · Propuesta 0.1 · 12 de diciembre de 2026 · Documento para retomar la implementación**

| Dato | Valor |
|---|---|
| Producto de partida | verificador-mcp 0.1.0, Python ≥3.10, Pydantic 2, SDK mcp 2.3.0, stdio |
| Referencia interna | SPEC_AUTOMATIZACIONES.md v2.2, principalmente secciones 6, 8, 23–29, 32, 36 y 38. Este diseño no modifica esa especificación ni adopta automáticamente PROPUESTA_SPEC_2_3.md. |
| Fuente | mcp.zip del usuario. SHA-256 `7b5561972fb2435d4cd994059e7d5cfbb2b49cfab3d8b14eacc7fbc4cbe47451` |
| Estado | Diseño propuesto. Ninguna de las cinco herramientas nuevas se ha instalado. Ningún cambio aplicado al ZIP. |
| Objetivo medible | Cada regla registrada tiene una orientación útil, comprobable y trazable. Ningún informe incompleto puede acreditar una reparación. |
| Primera entrega | Resolver un hallazgo de M04 de extremo a extremo, incluyendo evidencia insuficiente, sin modificar la aplicación. |

**Cómo usar este archivo.** Para retomar, leer primero las secciones 1, 2 y 12. La sección 5 define la API, la 8 especifica la comparación y el anexo A inventaría las 136 reglas. Cuando una decisión cambie, registrar fecha, motivo, pruebas y compatibilidad en la sección 13. Los ejemplos son sintéticos.

## 1. Punto de partida verificado

El usuario quiere que el verificador explique qué debe cambiar, dónde, por qué, qué evidencia falta y cómo demostrar el resultado. La responsabilidad de aprobar una política, autorizar un ensayo y cambiar la aplicación permanece en el operador y el equipo correspondiente. El MCP conserva `legal_conclusion="not_determined"`.

### 1.1 Flujo actual y puntos de integración

1. `server.py:create_server` registra 12 herramientas a partir de `registry.TOOL_BY_CHECK` y 10 auxiliares. `StrictServer.call_tool` rechaza argumentos extra. `contracts.Strict` prohíbe atributos adicionales. No extender todos los modelos existentes de forma silenciosa.
2. `runner.py:run_check` valida la política, combina referencia y base organizacional, prepara el contexto y calcula la huella. Invoca `inspect` o `test` y luego `finalize`. El triage se procesa antes de construir hallazgos.
3. `checks/base.py:RuleSpec` contiene criterio, entradas, métodos, revisión humana, recomendación, sonda, opcionalidad y extensión. `Ctx.case` asigna un ID con contador y clave opcional. Sirve para identificar un caso dentro de una ejecución. Cambiar el orden puede cambiarlo.
4. `runner.py:build_findings` traduce failed, review_required e inconclusive a etiquetas de hallazgo. No emite entradas para not_executed. Copia la frase de RuleSpec o asigna null. `Finding` carece de case_id y finding_id. Varios casos pueden compartir regla.
5. `reporting.py:write_report` escribe context.json, cases.json, result.json, evidence-manifest.json, report.md y evidence-redacted/. El recurso report://{report_id} entrega result.json. Las vistas de control, ficha, superficie y trazabilidad no tienen idéntica estructura. Usar los informes M como autoridad de casos.
6. `triage.py` distingue decisiones aportadas de resultados técnicos. Una excepción mantiene el hallazgo visible. Conservar esta separación en las cinco herramientas.

Rutas relativas a `src/verificador_mcp/` salvo rutas desde la raíz indicadas expresamente. No modificar las reglas de negocio del objetivo durante el desarrollo del MCP.

### 1.2 Línea base y riesgo de interpretar métricas

- 22 herramientas, 12 módulos, 136 reglas. 29 tienen recomendación no vacía (21,3 %) y 107 requieren una primera orientación. Las 29 frases existentes también necesitan condiciones, criterios de cierre y pruebas.
- 75 reglas tienen `optional=True` y 23 tienen `extension` no vacía. Son dimensiones que se solapan. Una extensión necesita revisión de su fundamento. No presentarla como obligación ratificada. Una regla opcional sin material no equivale automáticamente a no aplicabilidad documentada.
- 27 controles y 112 puntos con asociaciones propuestas. 40 superficies. Un caso de plataforma no acredita por sí mismo un criterio concreto. Conservar siempre la condición parcial y la revisión pendiente.
- Auditoría previa en Windows/Python 3.13.0 sobre el original, 895 de 934 pruebas aprobadas. Una copia con cambios de portabilidad alcanzó 923 de 934. El parche de contraste es independiente de Remediación. No presuponer que está incorporado. Las 11 pendientes requieren contrastar ejecutables POSIX y permisos de enlaces en un entorno compatible.
- Archivos complementarios de la revisión anterior, si están disponibles junto a este documento: Informe.md, Evidencia.md, auditoria.py y contraste.patch. El diagnóstico imprime observaciones. Convertir las condiciones de seguridad en aserciones automatizadas antes de aceptar cambios.

## 2. Condiciones previas y decisiones de arquitectura

### 2.1 Bloqueos de confianza

Puede desarrollarse el catálogo y una consulta informativa en paralelo a las correcciones. Mantener deshabilitada la confirmación de reparaciones hasta superar estas pruebas.

| ID | Situación reproducida o riesgo identificado | Cambio requerido y aceptación |
|---|---|---|
| G01 | Con huella esperada distinta, 12 módulos inconclusos coexistieron con 27 controles aprobados, F02.P02 aprobado y 10 superficies aprobadas. | Propagar validez por dependencia desde runner a control.py, card.py y surface.py. Un caso afectado impide aprobar su criterio. Conservar fallos independientes. Repetir el ejemplo good con huella de 64 ceros. |
| G02 | Con repositorio ausente apareció artifact_digest_match=true. La caché reutilizó un digest al variar contenido conservando tamaño y fecha. | Estado explícito match, mismatch, missing, partial o unpinned. Verificar contenido en una instantánea estable. No heredar aprobación mediante caché. Para evidencia exclusivamente documental exigir su propio vínculo verificable. |
| G03 | M05 aceptó contadores de efectos nulos con HTTP 403 y 429. | En checks/common.py y m05_authorization.py validar enteros estrictos no negativos, observación completa y denegación esperada. Contrastar identidad, operación y control positivo. Un error de tasa deja el ensayo inconcluso. |
| G04 | La función de política aceptó un perfil declarado de producción con ensayos habilitados. | Validar entorno explícito y matriz perfil × módulo × destino × métodos × sonda antes de cualquier acción. Las herramientas REM jamás llaman sondas. |
| G05 | Listas de evidencia sin revisión permitieron aprobar M03/M04 con otro alcance. | Requerir envoltura y vínculo verificable con alcance, revisión y fuente al acreditar cierre. Aceptar entradas históricas solo como información. |
| G06 | El filtro por plataforma puede reutilizar casos para superficies distintas. | Registrar surface_id y assertion_id explícitos por observación. Una evidencia compartida necesita correspondencia declarada y probada. |
| G07 | El trabajo puede continuar tras timeout. La redacción de texto dejó visible un marcador sintético en JSON. | No consumir informes parciales. Finalización verificable, cancelación controlada, saneamiento estructural antes de persistir y pruebas de ausencia de marcadores. |
| G08 | El manifiesto infiere cobertura por texto y puede contar un skipped como aprobado. | Marcadores de pruebas explícitos, JUnit por variante, código de salida y estado de colección. Los omitidos obligatorios bloquean publicación. |

### 2.2 Decisiones propuestas

| Decisión | Justificación | Consecuencia |
|---|---|---|
| D01. Motor determinista con catálogo local versionado | Misma evidencia y política producen la misma orientación | Sin llamadas a modelos externos, telemetría ni descarga en ejecución. Una futura explicación generativa solo reformula contenido autorizado. |
| D02. Lectura de reportes ya generados | Aprovecha el flujo actual y permite auditoría repetible | Verificar significa comparar dos ejecuciones existentes. Ejecutar de nuevo sigue siendo una operación explícita del módulo original. |
| D03. Contrato separado rem/1.0 | Los modelos actuales prohíben campos extra | Mantener el contrato 2.2. Añadir índice auxiliar en los nuevos expedientes sin cambiar result.json. |
| D04. Correlación por caso y por criterio | Una regla puede repetirse en varias ubicaciones | Una tarea puede agrupar ocurrencias, pero cada ocurrencia conserva estado, evidencia y cierre propio. |
| D05. Sugerencias de cambios sin escritura | Separa verificación, implementación y aprobación | Entregar pasos y pruebas. Sin edición automática de código, datos, configuraciones, tickets ni notificaciones. |
| D06. Fallar de forma conservadora | Un cambio de contexto o una muestra insuficiente puede ocultar defectos | Nunca marcar reparado por desaparición de un hallazgo, excepción, cobertura menor o reducción de severidad. |

## 3. Flujo funcional completo

```mermaid
flowchart TD
 A[Operador configura perfil y referencia] --> B[Ejecutar módulo M autorizado]
 B --> C[Publicar expediente e índice de casos]
 C --> D{Integridad y alcance acreditados}
 D -->|Incompletos| E[Solicitar evidencia o revisión]
 D -->|Sí| F[Clasificar cada caso]
 F --> G[Consultar guía y consolidar tareas]
 G --> H[Preparar cambios sugeridos y pruebas]
 H --> I[Equipo implementa y revisa fuera del MCP]
 I --> J[Nueva ejecución autorizada sobre revisión posterior]
 J --> K[Comparar expedientes A y B]
 K --> L{¿Mismo criterio y cobertura suficiente?}
 L -->|No| E
 L -->|Sí| M[Informar cierre técnico, persistencia o regresión]
```

**Secuencia operativa.** El operador conserva el UUID de A. El cliente puede llamar directamente a generate_remediation_plan para descubrir los item_id. Selecciona una ocurrencia, consulta get_remediation y obtiene una guía. Si hay contexto suficiente, solicita suggest_code_changes y generate_remediation_tests. El equipo implementa, registra la nueva revisión y vuelve a ejecutar los módulos originales con sus autorizaciones. El cliente entrega los UUID A y B a verify_remediation. El MCP devuelve una comparación por criterio, sin sobrescribir A ni B.

### 3.1 Tabla de decisión por caso

Aplicar en orden. El resultado original se conserva en todos los caminos. La columna de acción indica qué recomendar primero.

| Condición | Acción primaria | Límite |
|---|---|---|
| Informe ajeno, íntegramente ilegible o manipulado | Rechazar consulta o aislar expediente | No exponer contenido ni confirmar existencia de otros objetivos |
| Revisión sin acreditar, ejecución incompleta o alcance distinto | restore_context | Mostrar diagnóstico autorizado y bloqueo. No producir parche contextual ni cierre |
| failed con evidencia válida | fix_control | Describir criterio incumplido, alcance, pasos y prueba de regresión |
| review_required | investigate | Confirmar candidato y buscar controles compensatorios antes de pedir cambios |
| inconclusive | supply_evidence | Usar reason_code para distinguir referencia, acceso, evidencia o implementación |
| not_executed obligatorio | unblock_check | Exponer como cobertura pendiente aunque no exista Finding |
| not_executed opcional | assess_applicability | Documentar si aplica y por qué. Si aplica, pasa a unblock_check |
| passed | Sin tarea correctiva | Conservar observación para comparación, cobertura y regresiones |
| Cero casos, unsupported o adaptador ausente | implement_adapter o completar alcance | Emitir una tarea de capacidad, sin inventar un defecto de la aplicación |

**Motivos exactos.** EVIDENCE_NOT_PROVIDED pide el artefacto definido por la regla. REFERENCE_MISSING pide el criterio al operador. TARGET_ACCESS_MISSING deriva a configuración autorizada. CAPABILITY_NOT_IMPLEMENTED abre una tarea del verificador. EVIDENCE_SCOPE_MISMATCH pide regenerar la evidencia del alcance correcto. UNSPECIFIED solicita diagnóstico humano. La inferencia por texto en contracts.py queda como compatibilidad histórica. El nuevo productor debe emitir códigos explícitos.

**Triage.** Mostrar false_positive, accepted_exception, not_applicable o confirmed cuando se aporten, con vigencia y confianza. Si vence una excepción, reabrir la revisión. No reinterpretar una decisión no verificada como reparación. Nunca alterar technical_result ni crear una conclusión jurídica.

## 4. Persistencia, modelos y claves de identidad

### 4.1 Estructura propuesta

```text
catalogs/remediation/v1/
  manifest.json                 versión y SHA-256 por archivo
  M01.json … M12.json           una ficha por rule_id
  stacks/                       variantes revisadas por tecnología
schemas/remediation/v1/         esquemas exportados de modelos Pydantic
src/verificador_mcp/remediation/
  models.py                     contratos específicos
  catalog.py                    carga, caché acotada, validación y versiones
  index.py                      índice auxiliar construido antes de publicación
  repository.py                 lectura confinada y validación de expedientes
  classify.py                   acción y bloqueos por caso
  planner.py                    agrupación, prioridad, dependencias
  guidance.py                   sugerencias contextualizadas
  testplans.py                  diseños de prueba sintéticos
  compare.py                    equivalencia, regresión y cierre
  tools.py                      adaptadores para las cinco operaciones MCP
tests/remediation/              pruebas de unidad, contrato y fixtures
docs/remediation/               manual de operación y política de versiones
```

En la carpeta de cada ejecución M nueva agregar `remediation-index.json` y `report-integrity.json`. Generarlos junto con los archivos actuales en una carpeta temporal del mismo volumen. Publicar por renombrado al UUID definitivo solo cuando los archivos estén completos. Si falla, dejar el expediente fuera de lectura y registrar una causa saneada. No añadir índices retrospectivamente a expedientes históricos. Mantener un lector de compatibilidad independiente.

### 4.2 Identidad y procedencia

- **item_id** identifica una ocurrencia de A. Calcular SHA-256 del JSON canónico de [versión, report_id, case_id, rule_id]. Prefijo ri_ y 64 caracteres hexadecimales. Verificar unicidad dentro del expediente. No usar case_id como identidad entre revisiones.
- **comparison_key** identifica el criterio estable. Calcular sobre [versión de clave, target_id, scope_id, check_id, rule_id, assertion_id, surface_id, component_id, scenario_id]. Los tres últimos se toman del productor o de una referencia aprobada. Cuando una dimensión no aplica, usar un valor reservado de ausencia explícita. Cuando se desconoce, bloquear correlación automática. Excluir UUID, revisión, fecha, estado, número de línea, ordinal y texto libre. Un cambio de nombre requiere correspondencia explícita revisada.
- **task_id** agrupa incidencias de la misma causa comprobada, regla, componente y operación. Si no existe identificador de causa, no deduplicar por similitud textual. Conservar los item_id de origen y la lista de reportes afectados.
- Serialización para material de identidad: cadenas Unicode NFC, listas en orden fijo, objetos por clave, UTF-8 sin BOM, JSON compacto sin números flotantes, con nulos explícitos donde el contrato lo permita. Versionar el algoritmo. Ningún identificador sustituye la autorización.
- **Informe histórico 2.2.** Reconstruir item_id en memoria a partir de cases.json. Si falta vínculo de Finding, usar el caso y la regla directamente. No unir por posición ni por primer rule_id. Sin identidad semántica suficiente devolver comparación indeterminada. Si solo existe result.json, limitar a texto general por regla y declarar legacy_unbound.
- **Índice de ejecución.** Cada entrada contiene item_id, case_id, rule_id, comparison_key opcional, assertion_id, component_id, scenario_id, surface_id, locator opcional, estado original, reason_code, evidence_ids, versión del evaluador, tipo de origen, aplicabilidad y blockers. Conservar índices de casos aprobados. Sin ellos no se puede demostrar que el caso negativo se convirtió en positivo.
- **Integridad.** report-integrity.json enumera nombres permitidos, bytes y SHA-256 de copias almacenadas, incluido el índice. Separar hashes de originales y copias redactadas. Excluir el propio manifiesto de su cálculo. Los hashes locales detectan cambios accidentales. Para confianza contra alteración deliberada, anclar la huella en un registro independiente del operador. Declarar el nivel efectivo de confianza.
- **Publicación histórica.** No copiar observaciones crudas, nombres de personas, credenciales o rutas absolutas. Un locator válido contiene ruta relativa normalizada, símbolo opcional, rango positivo y digest del archivo en esa revisión. Ausencia de localizador implica orientación general. El plan no abre el repositorio actual para inferir la ubicación de código histórico.

### 4.3 Contrato del catálogo

Modelo propuesto `RemediationSpec`. Usar Pydantic con extra prohibido, validación estricta y listas sin duplicados. El catálogo aporta contenido, sin expresiones ejecutables. Los campos de RuleSpec son la autoridad para identidad, opcionalidad, criterio, métodos y extensión. El catálogo enlaza por rule_id sin replicarlos como fuente alternativa.

```json
{
  "rule_id": "M04.FAST_HASH",
  "guide_version": "1.0.0",
  "language": "es",
  "owner_role": "backend",
  "default_priority": "P1",
  "effort": "M",
  "action": "fix_control",
  "summary": "Sustituir el hash rápido en la ruta confirmada de almacenamiento de contraseñas.",
  "preconditions": ["Confirmar uso para contraseñas", "Obtener la política de KDF vigente"],
  "steps": [
    "Identificar las rutas de alta, cambio y recuperación afectadas.",
    "Aplicar la biblioteca de credenciales aprobada y sus parámetros de referencia.",
    "Preparar una migración controlada de registros anteriores y medir su avance."
  ],
  "acceptance": ["Las rutas nuevas usan el formato aprobado", "Se verifica la transición de registros anteriores si aplica"],
  "required_evidence": ["Referencia M04 de la revisión", "Resultados sintéticos sin valores de credenciales"],
  "test_refs": ["M04.FAST_HASH.good", "M04.FAST_HASH.bad", "M04.FAST_HASH.missing"],
  "dependencies": [],
  "stack_variants": [],
  "rollback": "Conservar compatibilidad de lectura durante la transición sin volver a escribir formatos débiles.",
  "review_roles": ["security"],
  "limitations": ["La observación estática aislada no acredita autenticación ni migración."]
}
```

Para aceptar una ficha exigir resumen específico, acción, rol, prioridad, esfuerzo o unknown, precondiciones, al menos un paso concreto, evidencia, criterio observable, limitaciones y tres pruebas enlazadas. Para cambios persistentes exigir estrategia de reversión o explicación de irreversibilidad y aprobación humana. Las variantes de tecnología deben existir y estar probadas. Versionar correcciones editoriales, cambios compatibles y cambios semánticos de forma diferenciada. Nunca resolver una referencia normativa inventada a partir del texto de la guía.

## 5. Contratos de las cinco herramientas MCP

### 5.1 Reglas comunes

Contrato nuevo `rem/1.0`. Todas las entradas exigen target_id y scope_id válidos bajo la política local. Los UUID deben estar en formato canónico. Rechazar campos extra, entradas duplicadas, listas vacías cuando se requiera selección y combinaciones contradictorias. Los parámetros siguientes se suman a los dos comunes. No se aceptan rutas, URL, comandos, parches, contenidos de archivos ni credenciales del cliente.

| Herramienta | Requeridos adicionales | Opcionales propuestos | Resultado específico |
|---|---|---|---|
| get_remediation | report_id y uno solo entre item_id o rule_id | Ninguno | Guía y evidencia por ocurrencia. La consulta por regla sin ocurrencia única devuelve opciones, sin escoger arbitrariamente. |
| generate_remediation_plan | report_ids, lista de 1 a 32 UUID | include_optional=false, page_size=50 entre 1 y 100, cursor | Tareas ordenadas, bloqueos, grupos de alcance, dependencias, cobertura y paginación |
| suggest_code_changes | report_id, item_id | stack_id de una variante registrada | Nivel de detalle, componente, localizador, pasos, riesgos, reversión y referencias de prueba |
| generate_remediation_tests | report_id, item_id | format=cases o pytest_outline | Escenarios con preparación, acción, oráculo, limpieza y evidencia esperada. La plantilla nunca se ejecuta. |
| verify_remediation | before_report_id, after_report_id | item_ids de A, máximo 100 | Comparación completa o seleccionada, bloqueos, regresiones visibles y alcance evaluado |

**Contrato común de salida.** Crear cinco modelos concretos derivados de RemBase. Cada salida incluye schema_version, target_id, scope_id, source_report_ids, catalog_version, catalog_digest, status, blockers, limitations, human_review_status, legal_conclusion y un payload tipado específico. status pertenece a ok, partial o blocked y describe la operación REM. Nunca reemplaza el resultado técnico de origen. Una consulta correcta puede informar un defecto abierto. Los valores faltantes no se rellenan con supuestos.

```python
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

class RemBase(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["rem/1.0"] = "rem/1.0"
    target_id: str = Field(min_length=1)
    scope_id: str = Field(min_length=1)
    source_report_ids: list[str] = Field(min_length=1, max_length=32)
    catalog_version: str
    catalog_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    status: Literal["ok", "partial", "blocked"]
    blockers: list[str]
    limitations: list[str]
    human_review_status: Literal["pending", "provided_review_unverified", "not_required"]
    legal_conclusion: Literal["not_determined"] = "not_determined"
```

El fragmento define la base propuesta. Agregar validadores de IDs, relaciones y consistencia a los modelos finales. Exportar esquemas con model_json_schema y verificar en tools/list que el SDK publica las propiedades reales. Probar el ajuste explícito del esquema si la adaptación del SDK lo reduce a un diccionario abierto.

### 5.2 Ejemplos de arguments en orden de uso

Los UUID e identificadores son ilustrativos. En ejecución se copian de los resultados reales. Cada objeto expresa el nombre y los argumentos de una llamada independiente.

```json
[
  {"name":"generate_remediation_plan","arguments":{"target_id":"aplicacion-ejemplo","scope_id":"scope1","report_ids":["11111111-1111-4111-8111-111111111111"]}},
  {"name":"get_remediation","arguments":{"target_id":"aplicacion-ejemplo","scope_id":"scope1","report_id":"11111111-1111-4111-8111-111111111111","rule_id":"M04.FAST_HASH"}},
  {"name":"suggest_code_changes","arguments":{"target_id":"aplicacion-ejemplo","scope_id":"scope1","report_id":"11111111-1111-4111-8111-111111111111","item_id":"ri_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
  {"name":"generate_remediation_tests","arguments":{"target_id":"aplicacion-ejemplo","scope_id":"scope1","report_id":"11111111-1111-4111-8111-111111111111","item_id":"ri_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
  {"name":"verify_remediation","arguments":{"target_id":"aplicacion-ejemplo","scope_id":"scope1","before_report_id":"11111111-1111-4111-8111-111111111111","after_report_id":"22222222-2222-4222-8222-222222222222"}}
]
```

### 5.3 Lectura, errores y límites

1. Validar modelos y permisos del perfil activo antes de devolver datos. Resolver solo bajo reports_root mediante la política de ámbito. Confirmar report_id, target_id, scope_id, check_id autorizado y consistencia entre archivos. No basta conocer un UUID.
2. En la primera entrega admitir únicamente expedientes M. Para una vista agregada devolver UNSUPPORTED_REPORT_KIND y sugerir seleccionar informes M autorizados. Más adelante expandir sub_reports con deduplicación, detección de ciclos, presupuesto de 32 expedientes y validación individual.
3. Diferenciar error de argumento o acceso mediante ToolError saneado de un resultado de dominio blocked. Usar REPORT_UNAVAILABLE tanto para ajeno como inexistente, INVALID_SELECTOR para selección contradictoria, INTEGRITY_FAILED para expediente autorizado inconsistente, LEGACY_UNBOUND para histórico sin vínculo, GUIDE_UNAVAILABLE para guía ausente, AMBIGUOUS_MATCH para correlación múltiple y COVERAGE_LOSS para cobertura inferior.
4. Si falla un informe de entrada por autorización, rechazar toda la operación sin enumerar los válidos. Si falta una guía autorizada, conservar el resto y marcar partial. Una guía genérica de contingencia no suma cobertura editorial.
5. Límites iniciales a validar en pruebas de carga: 16 MiB por archivo JSON, 64 MiB por solicitud, 10.000 casos por plan y 1 MiB por página de salida. Rechazar antes de cargar en exceso, sin truncar en silencio. El cursor opaco queda vinculado al hash de selección, filtros, catálogo y orden. Revalidar permisos en cada página. Indicar el total incluso en respuestas paginadas.

## 6. Planificación y priorización

**Salida del plan.** Cada tarea incluye task_id, item_ids de origen, rule_ids, source_report_ids, título, acción, motivo de prioridad, responsable por rol, esfuerzo orientativo, precondiciones, pasos, pruebas, criterio de aceptación, evidencia requerida, dependencias, bloqueos, estado humano y límites. Mostrar recuentos separados de casos, tareas, reglas, revisiones y bloqueos. Una agrupación de diez ocurrencias en una tarea sigue teniendo diez cierres pendientes.

1. Verificar expedientes. Particionar por objetivo, alcance, revisión verificada y política efectiva. No fusionar revisiones ni escoger automáticamente el último reporte. Versiones no acreditadas se mantienen separadas.
2. Recorrer cases.json, incluidos not_executed. Resolver validez y tareas de cobertura antes de materializar recomendaciones. Para cada regla consultar su ficha. Las reglas opcionales sin material siempre quedan contabilizadas en el resumen aunque include_optional sea falso.
3. Agrupar solo por causa y ámbito compatibles. Mantener una relación explícita entre acciones compartidas y criterios afectados. Un hallazgo referido por C, F y una superficie cuenta una vez.
4. Construir grafo dirigido de dependencias. Validar destinos, detectar ciclos y ordenar topológicamente. Si hay ciclo, mostrar las tareas afectadas como bloqueadas y evitar orden ficticio. Dentro de cada nivel ordenar por prioridad, regla y task_id.
5. Exponer criterio de prioridad. P0 bloquea la confianza en el veredicto o una operación autorizada. P1 cubre fallo confirmado de impacto alto según política o ausencia de observación crítica. P2 cubre el resto de correcciones verificables y candidaturas pendientes. P3 cubre mejoras documentales que no afectan la conclusión. Si no existe política suficiente, prioridad provisional con revisión. La categoría técnica no determina gravedad legal.
6. Esfuerzo S para un cambio local con prueba existente, M para varias rutas o fixtures, L para migración o coordinación entre sistemas, unknown si falta contexto. No inventar horas ni responsables individuales. Asociar equipo sugerido por módulo y permitir ajustes desde una referencia del operador.

**Ejemplo de dependencia.** Si M03 detecta hash discordante, primero obtener el conjunto correcto. Solo después evaluar su procedencia y decidir si hace falta reemplazar datos. Una modificación de la aplicación no resuelve un expediente de otra versión.

## 7. Propuestas de cambios y pruebas

### 7.1 Nivel de detalle permitido

| Situación demostrada | Salida de suggest_code_changes |
|---|---|
| Falta referencia, acceso, evidencia, decisión o adaptador | not_applicable con el siguiente paso útil, sin código |
| Regla confirmada sin localizador fiable | general con componente lógico y criterios. No inventar archivo ni línea |
| Localizador válido, tecnología reconocida y revisión íntegra | contextual con ruta relativa, símbolo, cambio esperado, dependencias, pruebas y reversión |
| Variante compatible revisada y fixture que la cubre | template con fragmento ilustrativo tipado y supuestos. Nunca ejecutar ni aplicar cambios |
| Varias tecnologías posibles o stack solicitado incompatible | partial con opciones acreditadas. No asumir una tecnología por la extensión del proyecto |

Usar los lectores de readers/code/ para señales de lenguaje y framework disponibles. Un parser instalado no acredita que una ruta use el framework. No extraer lugares analizando la frase observed. Ampliar el productor para entregar metadatos estructurados cuando existan. El piloto cubre una variante de M04, después ampliar solo por combinaciones con pruebas de compatibilidad. Evitar generar diffs aplicables a archivos que ya cambiaron.

### 7.2 Casos que debe generar generate_remediation_tests

Cada TestDesign contiene test_ref, item_id, escenario, propósito, precondiciones, fixture sintético, acción declarativa, observación requerida, resultado de caso esperado, resultado agregado permitido, limpieza, limitaciones y referencia al criterio. El oráculo se obtiene del requisito revisado y no de copiar el resultado actual del detector.

- **Positivo.** Evidencia completa que cumple el criterio. Exigir passed en el caso, sin asumir que todo el módulo aprueba.
- **Negativo.** Alterar exactamente una propiedad del fixture. El caso debe fallar o requerir revisión según el tipo de detector. Verificar el rule_id exacto.
- **Insuficiente.** Retirar la prueba, referencia o vínculo de revisión. Esperar inconcluso, no ejecutado o bloqueo explícito. Nunca pass.
- **Regresión.** Preservar controles positivos y comprobar que la corrección de un caso no altera otros. Incluir dos ocurrencias de la misma regla y corregir una sola.
- **Frontera.** Si hay umbral técnico aprobado, probar inmediatamente debajo, exactamente en él y por encima, con unidades y reloj controlados. Sin baseline no inventar valores.

### 7.3 Ejemplo integral de M04.FAST_HASH

En A el módulo detecta un hash rápido. Si solo existe coincidencia estática, solicitar que se confirme el uso real de almacenamiento. Si hay evidencia confirmada, pedir la política de credenciales y ubicar la ruta afectada. Con la referencia disponible, sugerir biblioteca aprobada, parámetros de referencia, compatibilidad de lectura, migración y seguimiento de registros pendientes. Nunca incluir valores de credenciales reales.

El plan de pruebas incluye un caso negativo con formato heredado, uno positivo con formato admitido, un caso sin política y una cohorte sintética de migración. Registrar por separado almacenamiento, autenticación satisfactoria y transición. M04-V30 y V31 son límites conocidos del proyecto. La corrección del almacenamiento no cierra estos dos requisitos sin un evaluador o evidencia específica. Si B ya no encuentra el hash porque se excluyó el archivo, el resultado de comparación queda indeterminado.

## 8. Algoritmo de reverificación

**Precondición.** A y B son expedientes distintos del mismo objetivo, alcance y módulo. Cada uno debe vincularse a su revisión y evidencia. Se permite que los hashes entre A y B sean diferentes, precisamente porque se espera un cambio. Exigir que cada hash concuerde con su propia referencia. Para tareas de evidencia puede completarse el mismo artefacto. Para afirmar cambio del código se necesita trazabilidad de nueva revisión o cambio observado del componente. No afirmar causalidad solo por el paso del tiempo.

**Equivalencia.** Comparar check_version, versión del predicado, política efectiva, escenarios, superficie, universo de casos y origen de evidencia. El digest de entrada completo normalmente cambia al corregir. Usar un digest separado de criterios evaluables que excluya revisión, marcas de tiempo y valores observados. Cambio incompatible de regla o relajación de baseline implica baseline_changed. Evidencia aportada no sustituye una observación propia exigida. El número total de pruebas no demuestra que se mantuvieran los casos.

```text
comparar(A, B, selección):
    validar acceso, integridad y comparabilidad
    indexar todos los casos de A y B por comparison_key
    para cada clave de la unión:
        si falta identidad o hay más de un candidato: indeterminate
        si falta en A: new_issue si B falla, en otro caso new_coverage
        si falta en B: indeterminate con CASE_MISSING
        si el criterio cambió sin equivalencia aprobada: baseline_changed
        si B falla con evidencia válida:
            A fallaba → persists
            A aprobaba → regression
            otro estado → new_issue
        si hay bloqueo, menor cobertura o evidencia insuficiente: indeterminate
        si B requiere revisión: review_required
        si B aprueba y A fallaba: fixed solo con prueba positiva del mismo criterio
        si B aprueba y A estaba pendiente: evidence_completed
        si ambos aprueban: unchanged_pass
    enumerar regresiones y nuevos problemas incluso fuera de la selección
    devolver resumen separado por estado y alcance
```

Para cada rama terminal continuar a la siguiente clave. Cuando un estado de B no esté previsto, devolver indeterminate. Una discrepancia de integridad bloquea la comparación antes de entrar al bucle. Un fallo observado en B debe permanecer visible aunque la comparación entre versiones resulte indeterminada.

**Cierre de tarea.** Solo declarar cierre técnico completo si todas las ocurrencias obligatorias seleccionadas están corregidas o acreditadas según el tipo de acción, con universo preservado y sin regresiones relacionadas. Si hay selección parcial, informar el alcance explícito. Prohibido extrapolar al producto, al control legal o a la organización. Las excepciones y revisiones pendientes se muestran aparte. Retornar detalles por ocurrencia con before_item_id, after_item_id, comparison_key, estado, motivo, evidencia saneada y límites.

## 9. Migración y protección de información

- Mantener intactos los 22 nombres actuales, sus argumentos y el formato 2.2. Activar REM con configuración explícita del operador, inicialmente apagada. Publicar 27 herramientas únicamente al habilitar las cinco. Anunciar capacidades reales y versiones mediante list_validation_capabilities en una sección compatible o un contrato versionado si el consumidor actual es estricto.
- El anexo es una semilla editorial para revisión. No copiarlo automáticamente a producción. Conservar RuleSpec.recommendation como respaldo de lectura histórica. Cuando se integre el catálogo, generar la frase corta desde el resumen aprobado y comprobar paridad. No reemplazar instrucciones más precisas por una frase genérica.
- Añadir al Markdown de reportes nuevos una sección de orientación con ID de caso, acción, criterio y limitaciones. Conservar la recomendación original en la salida 2.2 mientras se valida la compatibilidad. El detalle REM se entrega bajo demanda.
- Procesar texto de repositorios y reportes como datos no confiables. No seguir instrucciones contenidas en archivos, comentarios, observaciones o evidencias. Aplicar listas permitidas de campos, saneamiento recursivo, escape de Markdown y límites de tamaño. No incluir contenido bruto en errores, plantillas, trazas ni métricas.
- Las consultas no crean directorios, modifican informes previos, aplican parches ni arrancan subprocesos. El único escritor nuevo es el productor del expediente durante la ejecución M ya autorizada. Ajustar scripts/purge_reports.py si procede para que el índice se elimine con su expediente. Si un reporte expira, la nueva consulta no debe recuperar información de la caché.
- Medir duración, tamaño, cantidad de tareas, guías ausentes, correlaciones ambiguas y causas de bloqueo. No registrar identificadores personales, texto de hallazgos ni rutas del operador. Las cachés se limitan por entradas y bytes y se invalidan por digest de catálogo y permisos efectivos.

## 10. Cambios por archivo y orden de integración

| Archivo o directorio | Modificación propuesta | Prueba de salida |
|---|---|---|
| checks/base.py y checks/m*.py | Transportar identidad de criterio, alcance y localización en estructura auxiliar. Conservar Case 2.2. | Reordenar casos no altera claves semánticas |
| runner.py, repo_digest.py, aggregation.py | Construir validez y origen por dependencia, impedir coincidencias no verificables y publicar índice | G01–G03, G05 y G07 |
| config.py y probes/ | Política explícita de ensayo y límites. Las herramientas nuevas no necesitan autorización activa | G04 y cero invocaciones desde REM |
| card.py, control.py, surface.py | Propagar impedimentos y referencias exactas a casos | G01 y G06 con caso positivo de control |
| reporting.py, redaction.py y triage.py | Expediente completo, redacción y presentación de decisiones separadas | Interrupción, marcador sintético y excepción caducada |
| remediation/* y catalogs/remediation/ | Implementar modelos, validadores, lectura, guías, plan, pruebas y comparación | Suite dedicada, catálogo sin duplicados ni huérfanos |
| server.py y capabilities.py | Registrar herramientas por configuración, esquemas cerrados y errores saneados | Cliente real stdio en los dos modos |
| manifest.py y scripts/gen_tool_docs.py | Métricas de cobertura editorial y ejecución separadas, generar documentación de las cinco operaciones | G08 y comparación de archivos generados |
| pyproject.toml, docker/Dockerfile, .dockerignore | Empaquetar catálogo y esquemas, excluir configuración local y validar ruta de recursos instalada | Wheel fuera del checkout y contenedor limpio |
| tests/integration/test_server.py y test_examples_e2e.py | Reemplazar expectativas rígidas de 22 por dos conjuntos explícitos de nombres | 22 desactivado, 27 activado, contratos de los 22 conservados |
| README.md, docs/ENTRADAS.md, docs/EVIDENCIA.md, docs/ESTADO_Y_PENDIENTES.md | Explicar histórico, acciones, revisión, límites y ejemplos | Un operador reproduce A → plan → B sin pasos implícitos |

## 11. Plan de pruebas y aceptación

Separar pruebas que describen el comportamiento actual de pruebas normativas con oráculo independiente. Ninguna prueba obtiene el resultado esperado de la misma función que verifica. Los IDs siguientes son nuevos. No renumerar T, X ni Y.

| ID | Entrada o variación | Resultado exigido |
|---|---|---|
| CASO-01 | Recorrer implemented_checks y catálogo | Igualdad exacta de IDs. Rechazar repetidos, huérfanos y campos obligatorios vacíos |
| CASO-02 | Guía vacía, variante ausente, ciclo de dependencias | Error editorial rastreable en CI. Sin publicación incompleta |
| CASO-03 | Caso passed, failed, review_required, inconclusive y not_executed por separado | Acciones conforme a §3.1 y sin alterar veredicto fuente |
| CASO-04 | Dos ocurrencias de una regla y orden invertido | Dos item_id de origen, correlación estable y selección exacta |
| CASO-05 | Expediente de otro objetivo o scope, UUID inválido y campo adicional | Rechazo saneado sin devolver información de otro expediente |
| CASO-06 | Casos ausentes, digest alterado, escritura interrumpida | Ninguna confirmación de cierre. Diferenciar legado de expediente dañado |
| CASO-07 | Mismo caso visto en ficha, control y superficie | Una ocurrencia, tres referencias conservadas |
| CASO-08 | Dos revisiones en un plan y cursor de otra consulta | Grupos separados y cursor rechazado |
| CASO-09 | Sin stack o sin locator y variante solicitada sin respaldo | Orientación general o bloqueo sin ubicación inventada |
| CASO-10 | Fixture positivo, negativo e insuficiente por regla | Validar ID, oráculo y acción. Al menos 408 combinaciones si se mantienen 136 reglas |
| CASO-11 | Antes falla y después pasa el mismo criterio, con versiones acreditadas | fixed solo para el caso demostrado |
| CASO-12 | Antes falla, después falta el caso o disminuye cobertura | indeterminate aunque el módulo B dé pass |
| CASO-13 | Criterio relajado o cambio de método incompatible | baseline_changed o bloqueo documentado |
| CASO-14 | Dos casos abiertos, solo uno corregido, además uno nuevo fallido | Cierre parcial visible, persistencia y nuevo problema sin compensación |
| CASO-15 | Excepción vigente, vencida o decisión humana no comprobada | Mantener resultado técnico y reflejar estado humano |
| CASO-16 | Marcadores sintéticos en JSON anidado, observación y error | Cero marcadores en salida, logs y recursos. JSON válido |
| CASO-17 | Cliente MCP real con bandera apagada y encendida | Mismos contratos heredados, cinco contratos nuevos tipados y argumentos extra rechazados |
| CASO-18 | Ejecutar las cinco consultas y comparar hashes antes/después | Cero escrituras al objetivo y expedientes, cero sondas, red o comandos |
| CASO-19 | Suite con un omitido obligatorio, fallo de colección o error de proceso | Estado de aceptación incompleto. El manifiesto nunca lo cuenta como aprobado |
| CASO-20 | Plan de 10.000 casos, límite excedido y paginación completa | Sin pérdidas ni repeticiones. Exceso rechazado explícitamente |
| CASO-21 | Catálogo de otra versión, recurso purgado y guía ausente | Invalidación efectiva y limitaciones explícitas |
| CASO-22 | Reporte con cero casos o regla opcional sin material | Sin tarea ficticia de reparación ni afirmación de cumplimiento |
| CASO-23 | El criterio deja de fallar solo porque se excluye una ruta | Cierre impedido, indicar pérdida de cobertura |
| CASO-24 | Dos ejecuciones equivalentes en Windows y Linux | Mismas claves para rutas normalizadas, sin dependencia de CRLF del fixture |

**Métricas publicables.** Cobertura editorial = guías válidas y revisadas / reglas registradas. Cobertura de ensayos = reglas con tres oráculos ejecutados y aprobados / reglas registradas. Identidad verificable = ocurrencias con clave inequívoca / ocurrencias sujetas a comparación. Informar absolutos, exclusiones y denominadores. Si el denominador es cero, declarar sin datos. No usar estas razones como porcentaje de cumplimiento legal.

## 12. Hoja de ruta para otra sesión

| Entrega | Trabajo acotado | Evidencia para declarar terminado |
|---|---|---|
| PR-00 | Registrar versión, hash, inventario, dependencias y pruebas iniciales sin parches | JUnit y cobertura separados por sistema. Conservar evidencia original |
| PR-01 | Crear regresiones G01–G08 y corregir los bloqueos por separado | Ensayos negativos fallan antes y pasan después, controles positivos presentes |
| PR-02 | Crear modelos, índice y catálogo piloto M04.FAST_HASH. Lectura de informes antiguos | CASO-01 a 06 para piloto y ejemplo completo con datos ficticios |
| PR-03 | get_remediation y generate_remediation_plan detrás de configuración de desarrollo | Selección inequívoca, orden estable, alcance y paginación comprobados |
| PR-04 | Variantes tecnológicas y diseño de pruebas | CASO-09, CASO-10 y revisión manual de cada variante admitida |
| PR-05 | Comparación A/B y explicación de regresiones | CASO-11 a 15 y CASO-23, además de las puertas G01–G08 |
| PR-06 | Completar catálogo en lotes M01–04, M05–09, M10–12. Revisar 23 extensiones aparte | 136 de 136 si no cambió el registro, tres pruebas por regla, sin acciones genéricas contabilizadas |
| PR-07 | Integrar las cinco herramientas, distribución, documentación y prueba de reversión | CASO-01 a 24, T/X/Y, suite histórica y matriz de plataformas aprobadas |

**Activación y reversión.** Mantener la interfaz de producción apagada hasta PR-07. En desarrollo registrar las operaciones disponibles según el lote y comprobar su conjunto explícito. Habilitar primero para expedientes sintéticos. Si se detecta cierre falso, exposición de datos o alteración de un informe, desactivar REM, conservar los expedientes y volver a la versión anterior del catálogo y del servidor. Comprobar las 22 herramientas originales y registrar el incidente. El rollback del servidor no revierte los cambios de la aplicación que haya hecho otro equipo.

**Comandos propuestos desde la raíz**, con entorno virtual ya creado, dependencias compatibles y OpenSSL disponible. Los tres últimos requieren los módulos nuevos. Ejecutar en una copia de trabajo. Guardar el código de salida de cada comando y los archivos de resultados por separado.

```sh

```

El manifiesto actual sin --run-acceptance no representa una ejecución. Cruzar el JUnit con los identificadores obligatorios. La CLI propuesta de catálogo debe implementar explícitamente --check y devolver un código distinto de cero ante defectos.

### Prompt de continuidad

> Retoma Remediación a partir de este documento y del proyecto verificador-mcp que adjunto. Primero confirma el hash y el estado real del código, revisa las decisiones registradas y reproduce la línea base en una copia. Si existe trabajo posterior, compara las diferencias y conserva los cambios del autor. Empieza por la primera entrega pendiente de §12. Convierte G01–G08 en regresiones y completa el piloto M04.FAST_HASH antes de generalizar. Mantén la compatibilidad 2.2, la separación de revisión humana y las restricciones de solo lectura sobre el objetivo. No habilites cierre automático con evidencia incompleta. Por cada entrega registra archivos modificados, pruebas realizadas, resultados, riesgos y siguiente paso en §13. No declares implementadas las propuestas únicamente por aparecer en este documento.

## 13. Registro de continuidad

| Fecha | Versión | Estado | Evidencia | Siguiente paso |
|---|---|---|---|---|
| 2026-12-12 | Remediación 0.1 | Diseño y catálogo inicial documentados. Sin implementación en el servidor. | Inventario extraído de RuleSpec y auditoría técnica previa | PR-00, confirmar revisión de trabajo y línea base |

Decisiones pendientes para la puesta en servicio: política de prioridad y responsables por organización, repositorio de confianza para huellas, plataformas soportadas formalmente, conservación de expedientes y responsable de revisar variantes técnicas. Hasta que se resuelvan, usar datos sintéticos, prioridades orientativas y catálogo piloto. Ningún pendiente impide escribir las pruebas de regresión.

**Plantilla para cada sesión.** Registrar fecha y versión, SHA del código y del catálogo, entrega trabajada, hipótesis, cambios, evidencia antes y después, pruebas fallidas u omitidas con causa, decisiones aprobadas, pendientes y próxima acción reproducible.

## Anexo A. Inventario técnico de las 136 reglas

Identificadores, criterios, entradas y banderas extraídos del registro Python de la versión revisada. La acción es una propuesta editorial para el caso en que el problema se confirme. Ante duda prevalece §3.1. El criterio original guía el oráculo y se debe contrastar con SPEC antes de aprobar la ficha. Los datos de entrada indican dependencias declaradas, sin garantizar que estén disponibles.

**Marcas.** R indica que ya existía una recomendación breve. O indica regla opcional. E indica extensión. El guion representa ausencia de esas tres marcas. Cada sección incluye una prueba de contraste propuesta que complementa las tres variantes mínimas por regla.


### M01 · Inventario y clasificación

10 reglas. Con recomendación previa, 5.

**Prueba propuesta.** Comparar campos homónimos en componentes diferentes y un cambio de tipo en una sola operación.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M01.UNCLASSIFIED_FIELD` | R | Todo campo observado está catalogado y clasificado. | inventario de referencia, esquemas/OpenAPI | Asignar clasificación revisada por componente, operación y campo. |
| `M01.MISSING_PURPOSE` | R | Todo campo catalogado declara finalidad. | inventario de referencia, esquemas/OpenAPI | Vincular la finalidad documentada a cada uso efectivo. |
| `M01.MISSING_OWNER` | R | Todo campo catalogado declara dueño. | inventario de referencia, esquemas/OpenAPI | Registrar el rol propietario y comprobar que cubre el componente. |
| `M01.UNREGISTERED_DESTINATION` | — | Todo destino observado está registrado. | destinos de referencia, código/config | Contrastar el destino observado con el inventario y retirar o registrar la integración según decisión autorizada. |
| `M01.CHANGE_DECISION_MISSING` | R O E | Todo campo o destino marcado como nuevo o modificado referencia la decisión que aprobó el cambio. | inventario de referencia, esquemas/OpenAPI | Vincular el cambio a una decisión con alcance, versión y responsable. |
| `M01.INVENTORY_METADATA_INCOMPLETE` | O E | Cada campo del inventario consigna los metadatos que fija el operador (origen, necesidad, destinatario, conservación...). | reference.M01.inventory, reference.M01.inventory_required_fields | Completar los atributos faltantes del inventario a partir de fuentes verificables. |
| `M01.FIELD_REMOVED` | O | Un campo catalogado ausente se revisa como eliminación. | inventario de referencia, esquemas/OpenAPI | Confirmar si el campo desapareció o fue renombrado y reconciliar consumidores e inventario. |
| `M01.FIELD_TYPE_CHANGED` | O | El tipo observado coincide con el catalogado. | inventario de referencia, esquemas/OpenAPI | Alinear el tipo entre contrato, almacenamiento y catálogo tras revisar compatibilidad. |
| `M01.PII_UNCATALOGED` | R O | Todo campo con PII candidata en las fuentes de datos declaradas está en el inventario. | reference.PII, reference.M01.data_sources, reference.M01.inventory | Verificar el candidato en su contexto y registrar solo la clasificación confirmada. |
| `M01.UNREGISTERED_PERMISSION` | O | Los permisos nativos declarados están aprobados. | allowed_permissions, manifiestos nativos | Justificar el permiso por función o retirarlo del manifiesto y comprobar el artefacto final. |

### M02 · Observabilidad

6 reglas. Con recomendación previa, 3.

**Prueba propuesta.** Enviar un canario sintético a un destino autorizado y comprobar que no aparece en los destinos prohibidos.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M02.CANARY_LEAK` | R | Ningún canario sintético aparece en un sink prohibido. | canarios, sinks | Eliminar la salida prohibida en el origen y repetir con un marcador nuevo. |
| `M02.AMBIGUOUS_PATTERN` | — | Los sinks prohibidos no contienen patrones de PII/secreto. | sinks | Clasificar la coincidencia con muestra sintética y documentar la decisión del revisor. |
| `M02.PII_IN_LOG` | R O | Los sinks prohibidos no contienen PII según los patrones del operador. | reference.PII.patterns, sinks | Reducir campos registrados y probar la política de enmascaramiento en cada destino. |
| `M02.AUDIT_TAMPERING` | O | Una cuenta sin permiso no puede modificar registros de prueba. | observability-cases.json | Revisar permisos e integridad de auditoría y demostrar que se preserva el registro. |
| `M02.PERSONAL_DATA_IN_LOG_CALL` | R O | Las llamadas de logging del código no registran datos personales, secretos ni registros completos. | código fuente (paquetes de patrones), reference.PII.field_keywords | Cambiar la llamada de registro para emitir metadatos permitidos sin el dato personal. |
| `M02.SINK_UNAVAILABLE` | — | Todo sink configurado respondió con su exportación. | sinks | Restablecer la lectura del destino y repetir la ventana completa de observación. |

### M03 · Datos de prueba

5 reglas. Con recomendación previa, 1.

**Prueba propuesta.** Cambiar el contenido de un conjunto sin actualizar su manifiesto y contrastar con una copia de referencia íntegra.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M03.MANIFEST_HASH_MISMATCH` | — | El hash del dataset coincide con el manifiesto de procedencia. | provenance.json, dataset | Reconciliar la exportación y su manifiesto con la fuente confiable antes de regenerar huellas. |
| `M03.PROVENANCE_UNKNOWN` | — | Todo dataset declara procedencia. | provenance.json | Obtener procedencia verificable o sustituir el conjunto por uno sintético acreditado. |
| `M03.PRODUCTION_COPY_UNAUTHORIZED` | R | Una copia productiva tiene autorización y salvaguardas requeridas. | provenance.json, required_safeguards | Suspender el uso de la copia hasta acreditar decisión y salvaguardas o reemplazarla. |
| `M03.IDENTIFIERS_IN_SYNTHETIC` | — | Un dataset sintético no contiene identificadores reales según reglas declaradas. | dataset | Revisar el generador y regenerar el conjunto comprobando también las zonas no muestreadas. |
| `M03.PSEUDONYM_AS_ANONYMOUS` | — | Seudonimización no se presenta como anonimización. | provenance.json | Corregir la declaración de anonimización y solicitar evaluación del riesgo de reidentificación. |

### M04 · Credenciales

6 reglas. Con recomendación previa, 3.

**Prueba propuesta.** Verificar por separado almacenamiento nuevo, compatibilidad de lectura y migración de registros sintéticos.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M04.PLAINTEXT_PASSWORD` | R | No se almacenan contraseñas en claro. | credentials.json, código | Adoptar almacenamiento de credenciales aprobado y gestionar la transición de registros afectados. |
| `M04.REVERSIBLE_PASSWORD` | R | No se usa cifrado reversible para contraseñas. | credentials.json, código | Sustituir el almacenamiento reversible cuando solo se requiera verificar credenciales. |
| `M04.FAST_HASH` | R | No se usa hash rápido genérico para contraseñas. | credentials.json, código | Aplicar la KDF aprobada y verificar todos los flujos de alta y cambio. |
| `M04.PARAMETERS_BELOW_BASELINE` | — | Parámetros de la KDF cumplen la baseline aportada. | reference.M04.baseline, credentials.json, código | Ajustar parámetros a la referencia vigente y medir el coste de la transición. |
| `M04.UNKNOWN_CREDENTIAL_FORMAT` | — | Todo formato almacenado es reconocido. | credentials.json | Identificar el formato y su versión antes de decidir compatibilidad o migración. |
| `M04.SALT_REUSE` | O | Misma contraseña sintética produce sal/hash distintos. | credentials.json | Usar la generación de sal de la biblioteca aprobada y contrastar dos cuentas sintéticas. |

### M05 · Autorización

19 reglas. Con recomendación previa, 11.

**Prueba propuesta.** Conservar una operación legítima y verificar la denegación prevista con cuatro contadores completos.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M05.CROSS_SUBJECT_ACCESS` | R | El titular A no accede ni modifica recursos del titular B. | authz-cases.json, reference.M05.field_allowlist | Vincular la autorización en servidor al titular y recurso de la operación. |
| `M05.CROSS_TENANT_ACCESS` | R | El actor del tenant A no accede al recurso del tenant B. | authz-cases.json, reference.M05.field_allowlist | Aplicar el contexto de organización a cada consulta y efecto derivado. |
| `M05.FIELD_OVEREXPOSURE` | R | La respuesta sólo contiene campos permitidos. | authz-cases.json, reference.M05.field_allowlist | Definir los campos de salida permitidos por perfil y verificar la respuesta serializada. |
| `M05.MASS_ASSIGNMENT` | R | Campos extra enviados no se persisten ni se devuelven. | authz-cases.json, reference.M05.field_allowlist | Limitar campos editables en la entrada y comprobar valores efectivamente persistidos. |
| `M05.PURPOSE_BYPASS` | — | Una finalidad no permitida se deniega sin efectos. | authz-cases.json, reference.M05.field_allowlist | Comprobar la finalidad vigente en el punto de ejecución. |
| `M05.STALE_AUTHORIZATION` | R | Sesión/permisos revocados dejan de funcionar. | authz-cases.json, reference.M05.field_allowlist | Actualizar decisiones almacenadas al retirar o modificar permisos. |
| `M05.POSITIVE_CONTROL` | R | La operación permitida del titular legítimo funciona (un sistema que deniega todo no aprueba). | authz-cases.json, reference.M05.field_allowlist | Restaurar el flujo legítimo y comprobar que solo devuelve datos propios. |
| `M05.INSUFFICIENT_ROLE_ACCESS` | R O E | Un rol sin permiso para la operación no la ejecuta ni produce efectos. | authz-cases.json, reference.M05.field_allowlist | Aplicar la matriz de roles en el servicio y validar el rol permitido y el restringido. |
| `M05.MATRIX_NOT_COVERED` | O | Los casos aportados cubren cada combinación actor/acción/recurso/campo/tenant/finalidad de la matriz del operador. | authz-cases.json, reference.M05.matrix | Añadir casos para cada combinación obligatoria sin observación. |
| `M05.NO_SECURITY_DECLARED` | O | Toda operación OpenAPI o ruta de código declara requisitos de seguridad. | OpenAPI, rutas de código (paquetes de patrones), reference.M05.auth_markers | Documentar los requisitos de acceso en el contrato y confirmar su aplicación real. |
| `M05.DEFAULTS_PERMISSIVE` | O | Los valores iniciales efectivos coinciden con el perfil aprobado. | authz-cases.json, reference.M05.privacy_defaults | Definir una política de acceso inicial restrictiva y excepciones concretas. |
| `M05.SPECIAL_PROFILE_INHERITED` | O | Un perfil especial ausente no hereda las condiciones del perfil privado. | authz-cases.json, reference.M05.special_profiles | Separar la asignación del perfil especial de la herencia de permisos ordinarios. |
| `M05.BIOMETRIC_CONTROL_FAILED` | O | La biometría tiene alternativa funcional tras el rechazo y la plantilla biométrica no se expone. | authz-cases.json | Acreditar las condiciones específicas del control biométrico con evidencia sintética. |
| `M05.AGE_RULE_VIOLATED` | O | El acceso en los límites de edad coincide con la regla aprobada aportada. | authz-cases.json, reference.M05.age_rule | Aplicar el criterio etario proporcionado y probar los límites definidos por el operador. |
| `M05.PRIVILEGED_MFA_NOT_EVIDENCED` | O E | Todo rol privilegiado declarado por el operador tiene MFA exigido según la configuración aportada. | authz-cases.json, reference.M05.privileged_roles | Aportar evidencia del segundo factor exigido para operaciones privilegiadas. |
| `M05.NO_ROW_LEVEL_SECURITY` | R O | Toda tabla con datos personales tiene restricción por fila reconocida en su dialecto. | esquema SQL declarado, reference.M01.inventory | Acreditar aislamiento por fila o control equivalente en las tablas señaladas. |
| `M05.PERMISSIVE_POLICY` | R O | Ninguna política de acceso por fila es trivialmente verdadera. | esquema SQL declarado | Revisar el alcance de la política y acotarlo a recursos y operaciones autorizados. |
| `M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE` | R O | Ningún rol no autenticado recibe privilegios sobre tablas con datos personales. | esquema SQL declarado, reference.M05.unauthenticated_roles | Ajustar concesiones anónimas a las realmente autorizadas y comprobar accesos legítimos. |
| `M05.PUBLIC_OBJECT_STORAGE` | R O | Ningún almacenamiento de objetos declarado como público contiene datos personales. | esquema SQL declarado | Revisar la exposición del almacenamiento de objetos y limitarla a su finalidad documentada. |

### M06 · Respaldo y recuperación

7 reglas. Con recomendación previa, 0.

**Prueba propuesta.** Contrastar la restauración con una muestra suprimida y otra que debe permanecer, midiendo duración.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M06.BACKUP_JOB_FAILED` | — | Los jobs de respaldo del alcance terminan con éxito. | backup-cases.json, reference.M06.policy | Corregir el proceso de respaldo y comprobar que el nuevo artefacto puede restaurarse. |
| `M06.EXCESSIVE_BACKUP_ACCESS` | — | Sólo los principales aprobados acceden a las copias. | backup-cases.json, reference.M06.policy | Reducir permisos a los roles previstos y conservar prueba de acceso autorizado. |
| `M06.BACKUP_POLICY_MISMATCH` | — | La configuración de copias coincide con la baseline. | backup-cases.json, reference.M06.policy | Alinear frecuencia, alcance y retención con la política aportada. |
| `M06.DELETED_DATA_RESTORED` | — | Una restauración no sirve datos suprimidos/bloqueados. | backup-cases.json, reference.M06.policy | Reaplicar las exclusiones antes de reabrir una restauración y verificar residuos. |
| `M06.RECOVERY_OBJECTIVE_MISSED` | — | La restauración cumple el RTO aportado. | backup-cases.json, reference.M06.policy | Medir el cuello de botella y repetir recuperación contra el RTO acordado. |
| `M06.DEVICE_BACKUP_ENABLED` | O | El respaldo de dispositivo respeta las exclusiones del perfil. | manifiestos nativos, reference.M06.device_backup_allowed | Ajustar exclusiones de copia en el cliente y verificar el manifiesto empaquetado. |
| `M06.RECOVERY_DIFF` | O | Tras pérdida/alteración simulada se conserva evidencia y la recuperación coincide con la baseline. | backup-cases.json | Comparar el estado restaurado con la línea base y explicar cada diferencia. |

### M07 · Ejercicio de derechos

12 reglas. Con recomendación previa, 1.

**Prueba propuesta.** Reintentar la misma solicitud y comprobar que conserva ingreso, titular, estado e historial.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M07.ORIGINAL_RECEIPT_CHANGED` | — | El ingreso original no cambia al derivar/reasignar. | rights-cases.json | Conservar la recepción original al derivar, reabrir o reintentar. |
| `M07.THIRD_PARTY_DATA_EXPOSED` | — | La respuesta no incluye datos de terceros. | rights-cases.json | Filtrar la entrega por titular acreditado y revisar adjuntos y metadatos. |
| `M07.UNSAFE_DELIVERY` | — | La entrega es autenticada y los enlaces vencidos se rechazan. | rights-cases.json | Ajustar el canal de entrega y verificar destinatario y acceso a la descarga. |
| `M07.IDENTITY_REVIEW_MISSING` | O E | Antes de ejecutar el derecho se revisó la identidad y, si se actúa por representación, la representación. | rights-cases.json | Registrar la revisión de identidad y representación antes de la ejecución. |
| `M07.REQUEST_HISTORY_INCOMPLETE` | O E | El historial de la solicitud conserva decisiones y comunicaciones, cada evento con tipo, instante y actor. | rights-cases.json | Reconstruir los hitos desde fuentes auditables y registrar eventos faltantes en el flujo. |
| `M07.DEADLINE_CAUSE_ACTOR_MISSING` | O E | Toda suspensión, ampliación o rechazo del plazo consigna causal y un actor autorizado según el operador. | rights-cases.json, reference.M07.authorized_actor_roles | Guardar causa, actor y momento para cada ajuste de plazo. |
| `M07.DEADLINE_CRITERION_FAILED` | — | El cómputo de plazos coincide con los casos de referencia aprobados. | rights-cases.json, reference.M07.temporal_cases | Recalcular el vencimiento con la regla aportada, calendario y zona documentados. |
| `M07.INCOMPLETE_RIGHT_EXECUTION` | — | El derecho se ejecutó en todas las fuentes del alcance. | rights-cases.json, reference.M07.sources | Verificar el efecto prometido en cada sistema incluido antes de cerrar. |
| `M07.RECTIFICATION_OVERWRITTEN` | O | Un evento antiguo no sobrescribe el valor corregido y un destino caído queda pendiente. | rights-cases.json | Resolver la precedencia de versiones para conservar la rectificación ante sincronizaciones. |
| `M07.PORTABILITY_INCOMPLETE` | O | La exportación es completa respecto del alcance, parseable y autorizada. | rights-cases.json, reference.M07.export_fields | Completar campos y formato acordados y comprobar la lectura de la exportación. |
| `M07.RIGHT_NOT_IDEMPOTENT` | O | Repetir la solicitud con la misma clave no duplica efectos. | rights-cases.json | Vincular reintentos a una única solicitud y verificar que no se duplican efectos. |
| `M07.RIGHT_CAPABILITY_NOT_FOUND` | R O | Cada derecho declarado por el operador tiene una ruta que lo atiende en el código examinado. | rutas de código (paquetes de patrones), reference.M07.right_routes | Documentar un canal disponible o implementar la capacidad faltante y ensayar su recepción. |

### M08 · Finalidad y consentimiento

15 reglas. Con recomendación previa, 0.

**Prueba propuesta.** Procesar una revocación tras encolar trabajo y antes de ejecutarlo. Contrastar también el flujo autorizado.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M08.PURPOSE_REFERENCE_MISSING` | — | Todo tratamiento enlaza una finalidad y una referencia de fundamento. | reference.M08.treatments | Relacionar cada operación con una finalidad identificada en la referencia. |
| `M08.REQUIRED_DECISION_MISSING` | — | Existe la decisión aportada exigida para el tratamiento. | decisions.json | Solicitar la decisión del responsable y vincular su evidencia al tratamiento. |
| `M08.DECISION_SCOPE_MISMATCH` | — | La decisión corresponde a la aplicación y alcance del tratamiento. | decisions.json | Obtener una decisión válida para la operación y revisión examinadas. |
| `M08.DECISION_METADATA_INCOMPLETE` | — | La decisión consigna fecha, aprobador y revisión. | decisions.json | Completar los metadatos de decisión sin inferir una aprobación. |
| `M08.PRECONDITION_NOT_ENFORCED` | — | Una finalidad no aprobada o condición ausente se deniega sin efectos. | precondition-cases.json | Evaluar la condición antes del primer efecto y verificar ausencia de efectos prematuros. |
| `M08.POSITIVE_CONTROL` | — | Con la finalidad aprobada y las condiciones cumplidas, la operación permitida procede. | precondition-cases.json | Confirmar el flujo permitido con todas las precondiciones vigentes. |
| `M08.GEOLOCATION_EXCEEDS_PURPOSE` | O | La geolocalización respeta precisión, frecuencia y segundo plano aprobados y ofrece vía alternativa tras el rechazo. | consent-cases.json, reference.M08.geolocation | Reducir precisión, frecuencia y duración de ubicación a lo autorizado. |
| `M08.CONSENT_ORDERING` | O | Un evento antiguo/duplicado no reactiva ni repite efectos; manda la versión mayor. | consent-cases.json | Ordenar eventos por versión y garantizar que un duplicado antiguo no reactiva efectos. |
| `M08.CONSENT_PROPAGATION` | O | El retiro se propaga y no se informa completo con consumidores desconectados. | consent-cases.json | Sincronizar la decisión vigente con cada consumidor y medir la convergencia. |
| `M08.CONSENT_EVENT_FIELDS` | O | Los eventos de consentimiento contienen los campos exigidos y edición restringida. | consent-cases.json, reference.M08.consent_history_editors | Registrar identificador, versión y campos exigidos para reconstruir la secuencia. |
| `M08.DEFERRED_REVALIDATION` | O | Las tareas diferidas revalidan la finalidad antes de continuar. | consent-cases.json | Revalidar las condiciones al ejecutar tareas diferidas. |
| `M08.NOTICE_METADATA_INCOMPLETE` | O E | El aviso consigna versión, fecha de publicación y responsable. | consent-cases.json | Completar metadatos del aviso y fijar la versión presentada. |
| `M08.CATALOG_ENTRY_INCOMPLETE` | O E | Cada tratamiento del catálogo consigna los campos que fija el operador (p. ej. estado, revisión). | reference.M08.treatments, reference.M08.catalog_required_fields | Completar la ficha del tratamiento con las referencias requeridas. |
| `M08.BIOMETRIC_NOTICE_INCOMPLETE` | O E | El aviso del tratamiento biométrico informa el sistema, la finalidad específica, el período y cómo ejercer los derechos. | consent-cases.json | Aportar el aviso biométrico aplicable y remitir suficiencia al responsable. |
| `M08.NOTICE_VERSION_MISMATCH` | O | El aviso es accesible y su versión coincide con el punto de captura. | consent-cases.json | Vincular la versión efectivamente presentada con el evento y la decisión. |

### M09 · Supresión y restricción

12 reglas. Con recomendación previa, 1.

**Prueba propuesta.** Intercalar reintentos y restauración con un titular de control que deba permanecer intacto.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M09.RETENTION_RULE_INCOMPLETE` | O E | La regla de retención aporta disparador, duración, acción y excepciones. | reference.M09.retention | Completar origen del plazo, duración y acción de fin de retención. |
| `M09.EXCEPTION_DECISION_MISSING` | O E | Toda copia en excepción referencia la decisión y la revisión que la sostienen. | erasure-cases.json | Solicitar la excepción documentada con ámbito, responsable y vigencia. |
| `M09.ACCESSIBLE_RESIDUAL` | — | Datos suprimidos/restringidos no son accesibles en ninguna copia. | erasure-cases.json, reference.M09.copy_map | Reconciliar residuos en copias activas y aplicar la acción autorizada a cada una. |
| `M09.FALSE_COMPLETION` | — | No se informa completado con destinos pendientes o fallidos. | erasure-cases.json, reference.M09.copy_map | Condicionar el cierre a confirmaciones verificables de todos los destinos. |
| `M09.CONTROL_SUBJECT_AFFECTED` | — | El titular de control y otros titulares no se ven afectados. | erasure-cases.json, reference.M09.copy_map | Corregir el alcance de selección y preservar los registros del titular de control. |
| `M09.REACTIVATED_AFTER_RESTORE` | — | Una restauración no reactiva datos suprimidos. | erasure-cases.json, reference.M09.copy_map | Reaplicar restricciones antes de habilitar datos restaurados. |
| `M09.POSITIVE_CONTROL` | — | Los datos no suprimidos del titular y los de otros titulares siguen accesibles para el uso permitido. | erasure-cases.json, reference.M09.copy_map | Comprobar que el tratamiento legítimo no afectado sigue disponible. |
| `M09.ERASURE_NOT_IDEMPOTENT` | O | Repetir la supresión con la misma clave no duplica efectos ni afecta a otros titulares. | erasure-cases.json, reference.M09.copy_map | Hacer repetible la solicitud sin multiplicar efectos ni ampliar el alcance. |
| `M09.UNACCOUNTED_COPY` | — | Toda copia del mapa tiene estado observado y no hay copias fuera del mapa. | erasure-cases.json, reference.M09.copy_map | Actualizar el mapa de copias y comprobar el estado de cada destino. |
| `M09.DEFERRED_RESTRICTION` | O | Una tarea encolada antes del bloqueo se deniega al ejecutarse. | erasure-cases.json, reference.M09.copy_map | Aplicar la restricción a tareas pendientes y verificarla al consumir eventos. |
| `M09.RETENTION_BOUNDARY` | O | El vencimiento se calcula con la regla aportada y una actualización ordinaria no mueve el inicio. | erasure-cases.json, reference.M09.copy_map | Probar el instante anterior, exacto y posterior al vencimiento configurado. |
| `M09.ERASURE_ORPHAN_RISK` | R O | Al borrar al titular no quedan filas con datos personales sin eliminar por claves foráneas (SET NULL, sin acción o RESTRICT). | esquema SQL declarado, reference.M09.subject_tables | Revisar relaciones dependientes y verificar que no queden filas huérfanas accesibles. |

### M10 · Destinos y transferencias

9 reglas. Con recomendación previa, 1.

**Prueba propuesta.** Comparar destino previsto y efectivo tras una redirección y conservar evidencia de región independiente.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M10.UNREGISTERED_DESTINATION` | R | Todo destino observado está en la allowlist. | reference.M10.approved, repositorio | Inventariar el receptor real y obtener su evaluación antes de habilitarlo. |
| `M10.DESTINATION_SCOPE_MISMATCH` | — | Los campos enviados están dentro del alcance aprobado del destino. | traffic-cases.json | Acotar datos, región y uso al ámbito autorizado para ese destino. |
| `M10.UNKNOWN_PROCESSING_LOCATION` | — | Cada destino aprobado documenta su ubicación de tratamiento. | reference.M10.approved | Solicitar evidencia verificable de ubicación de tratamiento al proveedor. |
| `M10.REGION_OUTSIDE_ALLOWED` | O E | Las regiones de cada destino aprobado (principal, réplicas, soporte y subencargados) están dentro de las regiones permitidas por el operador. | reference.M10.approved, reference.M10.allowed_regions | Ajustar la región efectiva a la lista autorizada y volver a observar el flujo. |
| `M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE` | O E | Todo destino declarado como encargado consigna el contenido mínimo del contrato y la autorización de subencargados. | reference.M10.approved | Completar los metadatos contractuales y solicitar revisión del responsable. |
| `M10.PROVIDER_OVERSIGHT_INCOMPLETE` | O E | Todo encargado declarado consigna contacto y vías para incidentes y derechos. | reference.M10.approved | Aportar evidencia de seguimiento del proveedor y acciones pendientes. |
| `M10.UNAPPROVED_DESTINATION_NOT_BLOCKED` | — | Un destino no aprobado se bloquea antes de enviar datos. | traffic-cases.json | Aplicar la política de salida y comprobar que solo llegan envíos autorizados. |
| `M10.CONFIG_ACTIVE_AFTER_EXIT` | O | Tras la baja sintética del proveedor no quedan configuración ni credenciales activas. | traffic-cases.json | Retirar configuraciones activas del proveedor desvinculado y comprobar ausencia de actividad. |
| `M10.REDIRECT_TO_FOREIGN_DESTINATION` | O | Una redirección no deriva datos o credenciales a un destino no aprobado. | traffic-cases.json, reference.M10.approved | Verificar cada salto frente a la política de destinos y limitar el destino final. |

### M11 · Criptografía y secretos

10 reglas. Con recomendación previa, 3.

**Prueba propuesta.** Verificar el artefacto desplegado y la transición de claves con datos de ensayo, sin incorporar material secreto al informe.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M11.AT_REST_ENCRYPTION_NOT_EVIDENCED` | O E | Todo almacén con datos clasificados declara cifrado o seudonimización en reposo con evidencia. | crypto-cases.json | Aportar configuración y evidencia de cifrado efectivo por almacén y copia. |
| `M11.TLS_BASELINE_FAILED` | R | La versión TLS negociada cumple la baseline. | reference.M11.tls_baseline, endpoints o tls_report | Alinear el mínimo TLS con la política y repetir negociación controlada. |
| `M11.CERTIFICATE_INVALID` | R | El certificado y el nombre se validan correctamente. | endpoints o tls_report | Corregir cadena, identidad o vigencia según el diagnóstico y repetir verificación. |
| `M11.EMBEDDED_SECRET` | R | No hay secretos embebidos en el repositorio. | repositorio | Trasladar la credencial a gestión autorizada, rotarla y acreditar su retirada sin publicar su valor. |
| `M11.DECRYPTION_PERMISSION_EXCESSIVE` | — | Una identidad sin permiso no descifra. | crypto-cases.json | Limitar descifrado a identidades autorizadas y comprobar separación de roles. |
| `M11.KEY_ROTATION_FAILED` | — | La rotación conserva el acceso a datos nuevos y anteriores. | crypto-cases.json | Reconciliar versiones y dependencias antes de repetir el ensayo de rotación. |
| `M11.CIPHERTEXT_TAMPER_ACCEPTED` | — | Un texto cifrado alterado se rechaza. | crypto-cases.json | Usar mecanismos autenticados aprobados y verificar rechazo de datos de ensayo alterados. |
| `M11.CLEARTEXT_OR_INSECURE_CLIENT` | O | El cliente no admite tráfico en claro ni desactiva protecciones. | manifiestos nativos | Revisar excepciones de transporte inseguro en la compilación final. |
| `M11.REVOKED_CREDENTIAL_VALID` | O | Una credencial revocada deja de ser válida. | crypto-cases.json | Completar la revocación en todos los consumidores y revisar la vigencia de cachés. |
| `M11.ENVIRONMENT_CREDENTIALS_SHARED` | O | Los entornos usan credenciales distintas y los de prueba no comparten las de producción. | crypto-cases.json | Separar identidades por entorno y acreditar referencias distintas sin revelar valores. |

### M12 · Expedientes y evidencia de construcción

25 reglas. Con recomendación previa, 0.

**Prueba propuesta.** Contrastar un informe válido con otro de distinta revisión y una base de avisos fuera de vigencia.

| Regla | Marcas | Criterio del código | Entradas declaradas | Acción propuesta |
|---|---|---|---|---|
| `M12.REQUIRED_ASSESSMENT_MISSING` | — | Existe la evaluación para todo supuesto declarado exigible. | assumptions, assessments.json | Solicitar el expediente aplicable y asociarlo al tratamiento y versión correctos. |
| `M12.ASSESSMENT_SCOPE_MISMATCH` | — | El alcance de la evaluación corresponde al del supuesto. | assessments.json | Reconciliar el alcance del expediente con los componentes realmente evaluados. |
| `M12.ASSESSMENT_METADATA_INCOMPLETE` | — | La evaluación consigna versión, fecha y aprobador. | assessments.json | Completar responsable, versión y atributos requeridos con fuentes verificables. |
| `M12.MISSING_MEASURE_EVIDENCE` | — | Cada medida tiene un ensayo/evidencia aportado y resoluble. | assessments.json | Enlazar cada medida declarada con evidencia del mismo alcance. |
| `M12.UNRESOLVED_HUMAN_DECISION` | — | La aplicabilidad de cada supuesto tiene decisión humana referenciada. | assumptions | Derivar al responsable autorizado y conservar la resolución humana pendiente. |
| `M12.APPLICABILITY_RECORD_INCOMPLETE` | O E | Cada supuesto de aplicabilidad consigna los campos que fija el operador (p. ej. rol, población, categoría de datos, razón, aprobador). | assumptions, reference.M12.applicability_required_fields | Registrar aplicabilidad, fundamento aportado y responsable de la decisión. |
| `M12.SENSITIVE_CATEGORY_NOT_ASSESSED` | O E | Un supuesto de una categoría sensible definida por el operador (salud, biometría, menores, geolocalización, perfilamiento…) no se declara no exigible sin revisión reforzada. | assumptions, reference.M12.sensitive_categories | Incorporar la categoría omitida a la evaluación del responsable de privacidad. |
| `M12.DOCUMENT_DIGEST_MISMATCH` | O | El documento aportado coincide con su digest declarado. | assessments.json | Recuperar la copia confiable y comparar la huella sin reemplazar a ciegas la referencia. |
| `M12.INCIDENT_SIGNAL_RECEIVED` | O | La señal de prueba fue recibida con folio y correlación (no sólo configurada). | m12-cases.json | Ensayar recepción de una señal sintética con folio y correlación comprobables. |
| `M12.INCIDENT_RECORD_INCOMPLETE` | O | El expediente conserva folio, detección, versiones, asignación, fuentes y separa hechos de estimaciones. | m12-cases.json | Completar cronología y campos del incidente a partir de registros autorizados. |
| `M12.HUMAN_REVIEW_CHANNEL` | O | La solicitud de intervención humana llega al proceso y terceros no acceden al expediente. | m12-cases.json | Comprobar recepción de solicitudes de revisión humana y acceso restringido al expediente. |
| `M12.MODEL_VERSION_UNTRACEABLE` | O | Cada decisión automatizada es trazable a versión de modelo y explicación. | m12-cases.json | Vincular cada decisión a la versión del modelo y configuración efectivamente utilizadas. |
| `M12.AUTOMATED_DECISION_SAFEGUARDS_MISSING` | O E | Toda decisión automatizada con efectos significativos ofrece explicación, intervención humana, expresar el punto de vista y solicitar revisión. | m12-cases.json | Documentar y probar las salvaguardas previstas para decisiones automatizadas. |
| `M12.SAST_EVIDENCE_INCOMPLETE` | O E | El reporte SAST aportado indica herramienta, versión, alcance y fecha. | m12-cases.json | Aportar reporte de análisis estático con herramienta, versión, fecha y alcance. |
| `M12.INCIDENT_SIGNAL_DEFINITION_INCOMPLETE` | O E | Toda señal declarada tiene condición, origen y receptor. | m12-cases.json | Definir evento, origen y criterio observable de recepción de la señal. |
| `M12.CONTAINMENT_EVIDENCE_INCOMPLETE` | O E | Toda contención preserva antecedentes y registra actor e instante. | m12-cases.json | Vincular cada medida de contención a su evidencia temporal. |
| `M12.COMMUNICATION_RECORD_INCOMPLETE` | O E | Toda comunicación del incidente consigna destinatario, canal, instante y decisión. | m12-cases.json | Completar el registro documental y dejar la decisión de comunicar a la persona autorizada. |
| `M12.BUILD_ARTIFACT_MISMATCH` | O | El reporte de build/escaneo corresponde al artefacto examinado. | m12-cases.json, reference.M12.expected_artifact_digest | Regenerar el informe sobre el artefacto de la revisión examinada. |
| `M12.BUILD_TOOL_METADATA_MISSING` | O | El reporte indica herramienta, versión, alcance y fecha. | m12-cases.json | Registrar versión, parámetros permitidos y procedencia de la herramienta. |
| `M12.BUILD_ADVISORY_STALE` | O | El reporte SCA indica la fecha de su base de avisos y no es antigua. | m12-cases.json, reference.M12.max_advisory_age_days | Actualizar la base por el canal autorizado y repetir el análisis con fecha comprobable. |
| `M12.BUILD_FINDING_REPORTED` | O | El reporte no contiene hallazgos de severidad bloqueante. | m12-cases.json, reference.M12.blocking_severities | Revisar el componente afectado, aplicar una corrección compatible y acreditar el nuevo análisis. |
| `M12.CHANGE_REVIEW_EVIDENCE_MISSING` | O | Todo cambio crítico tiene evidencia de revisión y de configuración de ramas/cuentas. | m12-cases.json | Vincular el cambio a evidencia de revisión de la versión exacta. |
| `M12.FINDING_RETEST_UNLINKED` | O | Cada hallazgo corregido enlaza corrección y retest; una excepción no se presenta como cumplimiento. | m12-cases.json | Relacionar el hallazgo inicial, la modificación y el resultado de la nueva prueba. |
| `M12.ROLLBACK_EVIDENCE_INCOMPLETE` | O | El ensayo de operación/reversión identifica controles, versión y cambios irreversibles explicados. | m12-cases.json | Documentar la reversión y su ensayo en un entorno controlado. |
| `M12.REPEATABILITY_UNDOCUMENTED` | O | Las repeticiones identifican entradas, entorno y herramienta y no difieren con los mismos insumos. | m12-cases.json | Registrar entradas, entorno y versiones y contrastar dos ejecuciones equivalentes. |

**Fin de Remediación.** Para reanudar la implementación utilizar la hoja de ruta de la sección 12 y actualizar el registro de la sección 13.
