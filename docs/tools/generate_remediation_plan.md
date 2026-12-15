# generate_remediation_plan · Ordenar tareas

Ordena tareas por informe y dependencias. Conserva todas las ocurrencias e indica pendientes. Requiere `remediation_enabled = true` en el perfil.

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `scope_id` | `str ` | sí |
| `report_ids` | `list[str] ` | sí |
| `include_optional` | `bool ` | no |
| `page_size` | `int ` | no |
| `cursor` | `Optional[str] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "report_ids": [
    "<UUID de M02>"
  ],
  "include_optional": false,
  "page_size": 20
}
```

## Resultado y decisión

Revisa tareas, dependencias, pendientes y paginación. Conserva la misma selección al continuar con cursor.

Usa UUID de módulos del mismo ámbito. No asigna responsables reales ni modifica el proyecto.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/remediation/workflow.py`.
