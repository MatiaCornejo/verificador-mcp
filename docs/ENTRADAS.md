
# Entradas por nivel

Flujo: el operador pide la plantilla → la completa → la guarda en `reference_root` → la valida → pide el plan. Ninguna tool escribe ni fija criterios.

| Nivel | Qué es | Tool |
| --- | --- | --- |
| global | Política fija del verificador | `get_global_policy` |
| organización | Umbrales y criterios reutilizables (edad, plazos, retención, TLS, KDF, backups, severidades, patrones de PII en la sección `PII`) | `get_input_template(level="organization")` |
| proyecto | Lo propio de la app: revisión, inventario, destinos, canarios, matriz, copias, evidencia | `get_input_template(level="project")` |

1. `get_input_template` devuelve `template` (vacío, sin umbrales) y `fields` (qué reglas dependen de cada campo).
2. Guardar como `<reference_root>/<id>.json`. El proyecto declara `"extends": "<id de la organización>"`.
3. `validate_input_file(level, reference_set_id)` informa claves desconocidas, tipos, campos de otro nivel y `pending`.
4. `plan_verification(reference_set_id, evidence_set_id)` lista por check lo que falta (por nivel), archivos de evidencia y sondas no disponibles.

Plantillas de **evidencia aportada** (casos dinámicos): herramienta de solo lectura `get_evidence_template(check, scope_id, reference_set_id?, kinds?)`; ver `docs/EVIDENCIA.md`.

Reglas: el proyecto puede añadir, no redefinir valores de la organización. Un campo faltante deja sus reglas en `inconclusive`/`review_required`, nunca `pass`. Listas `provenance/decisions/credentials`: ver `docs/EVIDENCIA.md`.
