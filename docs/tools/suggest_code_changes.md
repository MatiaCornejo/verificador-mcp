# suggest_code_changes · Revisar una propuesta

Sugiere pasos para la ocurrencia. Nunca escribe código ni lee el repositorio actual. Requiere `remediation_enabled = true` en el perfil.

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `scope_id` | `str ` | sí |
| `report_id` | `str ` | sí |
| `item_id` | `str ` | sí |
| `stack_id` | `Optional[str] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "report_id": "<UUID de M02>",
  "item_id": "<item_id>"
}
```

## Resultado y decisión

Revisa los pasos, aceptación, tecnología y reversión antes de autorizar una modificación.

La precisión depende del contexto capturado. Contrasta con la revisión actual. No aplica parches.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/remediation/workflow.py`.
