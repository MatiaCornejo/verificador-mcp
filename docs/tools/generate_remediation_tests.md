# generate_remediation_tests · Diseñar regresiones

Diseña tres casos sintéticos. El esquema pytest requiere fixtures y no se ejecuta aquí. Requiere `remediation_enabled = true` en el perfil.

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `scope_id` | `str ` | sí |
| `report_id` | `str ` | sí |
| `item_id` | `str ` | sí |
| `format` | `Literal['cases', 'pytest_outline', 'native_outline'] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "scope_id": "qa",
  "report_id": "<UUID de M02>",
  "item_id": "<item_id>",
  "format": "cases"
}
```

## Resultado y decisión

Interpreta preparación, acción, resultado esperado, evidencia y limpieza de cada caso. Ejecuta las pruebas adaptadas en un entorno aislado.

El diseño no equivale a una prueba ejecutada. Los formatos alternativos dependen de la tecnología y del material disponible.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/remediation/workflow.py`.
