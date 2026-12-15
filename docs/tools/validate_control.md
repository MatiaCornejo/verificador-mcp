# validate_control

Estado: **implementado** · evalúa un control legal C01..C27 sobre las reglas mapeadas a él.

## Llamada
Llamada común + `control_id` (C01..C27).

## Resultado
Por regla mapeada: `technical_result`, origen de evidencia, observado y casos. `coverage` cuenta reglas mapeadas/ejecutadas. Una regla sin evidencia deja el control en `inconclusive`: nunca `pass`.

## Límites
El mapeo control→regla es `agent_proposed` y `requirement_coverage=partial` (`src/verificador_mcp/control_map.py`). Necesidad, proporcionalidad y licitud (`human_residual`) siguen siendo revisión humana; `legal_conclusion` es `not_determined`.
