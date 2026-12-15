# validate_priority_card

Estado: **implementado** · evalúa F01–F10 orquestando los checks M por punto.

## Llamada
Llamada común + `card_id` (F01..F10) + `point_ids?` (omitido = toda la ficha). `point_ids` ajenos a la ficha => error.

## Resultado
Por punto: `technical_result`, `human_review_status`, reglas M mapeadas, observado, límites y `subcriteria` (el predicado del punto descompuesto en criterios, cada uno con las reglas que lo evalúan, `src/verificador_mcp/point_eval.py`). Un criterio sin regla es `unsupported` en un punto de implementación (impide `pass`) y `not_covered` en un escenario de prueba (se declara, no bloquea). Puntos I (propiedades) y P (escenarios) se informan por separado en `technical_coverage`. `subset=true` si se pidió un subconjunto: no se declara la ficha completa. `distinct_cases` vs `point_case_links` evita contar evidencia compartida como pruebas independientes.

## Límites
El mapeo punto→regla es `agent_proposed` y `requirement_coverage=partial`; requiere revisión humana (`src/verificador_mcp/point_map.py`).
