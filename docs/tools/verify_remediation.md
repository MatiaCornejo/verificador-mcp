# verify_remediation · Comparar dos inspecciones

Compara A/B sin ejecutar módulos. No autoriza cierres. Conserva diferencias fuera de selección. Requiere `remediation_enabled = true` en el perfil.

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `scope_id` | `str ` | sí |
| `before_report_id` | `str ` | sí |
| `after_report_id` | `str ` | sí |
| `item_ids` | `Optional[list[str]] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "before_report_id": "<UUID anterior>",
  "after_report_id": "<UUID posterior>"
}
```

## Resultado y decisión

Examina diferencias, bloqueos y regresiones. Verifica que se haya conservado la observabilidad y la cobertura.

Usa dos informes distintos del mismo módulo y alcance. No compara una regla arbitraria sin identidad estable. No ejecuta la corrección ni autoriza cierres.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/remediation/workflow.py`.
