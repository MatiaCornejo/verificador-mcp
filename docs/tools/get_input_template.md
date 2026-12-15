# get_input_template · Preparar criterios

Plantilla (sin valores) de lo que debe aportar el operador a nivel organización o proyecto. No escribe archivos. 

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `level` | `Literal['organization', 'project'] ` | sí |
| `checks` | `Optional[list[str]] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "level": "project",
  "checks": [
    "M02"
  ]
}
```

## Resultado y decisión

Devuelve la estructura de referencia y campos. Completa los valores y guarda el JSON en la carpeta references del anfitrión.

Usa organization o project. No uses una plantilla vacía como evidencia.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/server.py`.
