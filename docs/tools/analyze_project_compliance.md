# analyze_project_compliance · Inspección global

Inspecciona código, esquemas, exportaciones y logs del perfil. No certifica cumplimiento jurídico. 

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `scope_id` | `str ` | sí |
| `reference_set_id` | `str ` | sí |
| `evidence_set_id` | `Optional[str] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "reference_set_id": "demo",
  "evidence_set_id": "qa"
}
```

## Resultado y decisión

Devuelve modules, reports, blockers, decision, cases_by_status y findings. Usa reports.M02 para investigar el marcador.

Requiere project_analysis_enabled. Solo inspección. Revisa truncated y total_findings, la vista presenta como máximo 200 observaciones. La decisión humana queda pendiente.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/project.py`.
