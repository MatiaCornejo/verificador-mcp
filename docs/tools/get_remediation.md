# get_remediation · Consultar una ocurrencia

Consulta un expediente M generado con la remediación habilitada. Indicar rule_id o item_id. No aplica cambios. Requiere `remediation_enabled = true` en el perfil.

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `scope_id` | `str ` | sí |
| `report_id` | `str ` | sí |
| `item_id` | `Optional[str] ` | no |
| `rule_id` | `Optional[str] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "report_id": "<UUID de M02>",
  "rule_id": "M02.CANARY_LEAK"
}
```

## Resultado y decisión

Lee items, item_id, action, instruction y bloqueos. Guarda el identificador de la ocurrencia.

Selecciona exactamente un rule_id o item_id. Usa un informe de módulo íntegro y generado con remediación habilitada.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/remediation/tools.py`.
