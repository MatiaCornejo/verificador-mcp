# Guía de mantenimiento del verificador 1.0

## Fuentes de decisión

Lee la especificación y el manual de la raíz para identificar el requisito. Consulta `docs/normativa/`, `docs/fuentes/` y `compliance-security/` para el origen. El catálogo operativo es `catalogs/CATALOGO_VALIDACIONES_MCP.json`. Al discrepar las fuentes, documenta la diferencia, su impacto y quién debe decidir. Evita actualizar una expectativa de prueba únicamente para hacerla pasar. No modifiques citas ni textos normativos al corregir un detector.

La unidad de trabajo es una revisión técnica identificable. Registra objetivo, entorno, revisión del artefacto, huella de entradas, alcance y límites de la evidencia. El servidor proporciona un resultado técnico. La justificación legal, las excepciones, la aceptación del riesgo y el cierre corresponden a revisión humana.

## Mapa de navegación

| Cambio | Archivos que revisar |
|---|---|
| Perfil, argumentos y permisos | config.py, contracts.py, server.py, runner.py |
| Detección o regla | checks/mXX_*.py, checks/base.py, readers/, probes/ |
| Plantillas y evidencia | inputs.py, evidence_templates.py, templates/, docs/EVIDENCIA.md |
| Relación con la tesis | control_map.py, point_map.py, point_eval.py, traceability.py, catalogs/ |
| Cálculo de resultados | aggregation.py, project.py, control.py, card.py, surface.py |
| Evidencia persistida | reporting.py, redaction.py, repo_digest.py, remediation/repository.py |
| Propuestas y comparación | remediation/guides.json, guidance.py, technology.py, workflow.py, tools.py |
| Registro y cobertura | registry.py, capabilities.py, manifest.py, tests/validation/ |

Los nombres de código de la tabla se resuelven desde `src/verificador_mcp/`. No hay una segunda copia editable en Docker. Los estándares de entrada y las versiones de esquemas o detectores son independientes de la versión 1.0 del producto.

## Ejemplo de nueva regla

Supuesto didáctico en M02. Se desea comprobar que un destino marcado como obligatorio por el operador declara una ventana de observación. El identificador propuesto `M02.WINDOW_DECLARED` no forma parte del inventario actual.

1. Identifica el requisito y el control. Documenta por qué un destino condicionado es aplicable. No atribuyas una obligación técnica a la ley sin justificar el vínculo.
2. En `checks/m02_observability.py` agrega una RuleSpec única. Define entradas, tipo de evidencia, límites y recomendación. Reutiliza el lector de ventanas. Una ventana válida requiere dos instantes interpretables y ordenados.
3. Emite un caso por destino pertinente con identidad estable. Falta de material implica pendiente de evidencia. Una contradicción demostrada debe quedar localizada. No registres contenido sensible.
4. Actualiza el contrato de entrada si cambia, las relaciones justificadas y `remediation/guides.json`. El registro de acciones exige una entrada por regla. La guía debe indicar cómo conservar el funcionamiento del log sin exponer contenido.
5. Añade casos favorables, adversos, sin ventana y fuera de alcance en `tests/validation/scenarios_m02.py`, con `expect_cases`. Añade una regresión unitaria y comprueba los agregados. Revisa que el cambio de un destino no afecte a otros módulos.
6. Ejecuta las comprobaciones de abajo y revisa las diferencias. Regenera la tabla de herramientas, la guía del módulo y el manifiesto a partir de la ejecución completa. Guarda el vínculo entre regla, escenario y evidencia.

## Ejemplo de módulo adicional

Una propuesta de revisión de retención requeriría una referencia aprobada, por ejemplo un máximo de 30 días. Prueba 30, 45 y límite ausente como tres casos distintos. Antes de asignar otro ID, determina si el requisito pertenece a un módulo existente. Si se aprueba un módulo separado, define contrato, fuentes y evidencia, registra la clase en `registry.load_all` y la herramienta en `TOOL_BY_CHECK`. Revisa los identificadores admitidos en config.py, permisos, interfaces, mapas de puntos, controles, plantillas, catálogo, remediaciones, plataformas y la CLI. Actualiza las pruebas de cantidad fija, el agregado y el número de informes esperado. El producto vigente conserva M01–M12.

## Procedimiento de revisión

```bash
bash scripts/dev.sh test tests/validation -k M02
bash scripts/dev.sh contracts
bash scripts/dev.sh docs-check
bash scripts/dev.sh validation M02
bash scripts/dev.sh test
bash scripts/lab.sh
```

Los comandos invocan Docker. Las salidas de pruebas parciales no sustituyen la campaña completa. `docs-check` mantiene la entrada inmutable y produce candidatos en artifacts. Examina cada diferencia antes de incorporar al árbol el archivo aprobado. Si una salida previa dependía de un generador corregido, registra la razón del cambio. Los ocho contratos de modelos y el contrato del agregado están en `schemas/technical/`. Los cinco pares de remediación se conservan en `schemas/remediation/v1/`.

## Revisar sugerencias

Conserva el UUID individual y la revisión anterior. En get_remediation selecciona una regla o una ocurrencia. Verifica origen, bloqueo, acción y limitaciones. Usa generate_remediation_plan para ordenar tareas. Solicita pasos, criterios y reversión a suggest_code_changes. Obtén diseños de casos con generate_remediation_tests. Primero reproduce el problema en una copia. Tras un cambio autorizado repite con idéntico alcance y criterios y evidencia nueva. Usa verify_remediation solo entre informes comparables. Si desaparece el registro, falla la identidad o disminuye la cobertura, conserva el expediente abierto. Anota el resultado y la decisión humana.

## Entrega entre sesiones

Registra la ruta del árbol y su revisión, cambios, comandos, fallos pendientes, artefactos, revisión de documentación y próxima acción. Para entregar fuera del equipo revisa datos privados y derechos de redistribución. La creación de una distribución de usuario requiere petición independiente. El mecanismo de selección se describe en [packaging](../../packaging/README.md).

