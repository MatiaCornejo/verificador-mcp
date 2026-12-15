# validate_input_file · Validar criterios

Valida un archivo de referencia ya completado (forma, tipos, nivel y pendientes). No lo modifica. 

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `level` | `Literal['organization', 'project'] ` | sí |
| `reference_set_id` | `str ` | sí |
| `checks` | `Optional[list[str]] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "level": "project",
  "reference_set_id": "demo",
  "checks": [
    "M02"
  ]
}
```

## Resultado y decisión

Comprueba estructura y tipos de la referencia montada. Resuelve los campos pendientes antes de ejecutar.

El identificador corresponde al nombre sin extensión. Esta validación no demuestra la autenticidad del contenido.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/server.py`.
