# plan_verification · Planificar inspección

Qué falta antes de ejecutar: referencias por nivel, archivos de evidencia y sondas no disponibles. No ejecuta checks. 

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |
| `reference_set_id` | `str ` | sí |
| `evidence_set_id` | `Optional[str] ` | no |
| `checks` | `Optional[list[str]] ` | no |

## Ejemplo de argumentos

```json
{
  "target_id": "demo",
  "reference_set_id": "demo",
  "evidence_set_id": "qa",
  "checks": [
    "M02"
  ]
}
```

## Resultado y decisión

Identifica entradas pendientes, sondas y comprobaciones disponibles. Aporta material faltante o documenta el límite.

No ejecuta módulos ni recibe scope_id. No traslades datos reales a los ejemplos.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/server.py`.
