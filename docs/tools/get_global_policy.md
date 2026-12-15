# get_global_policy · Política del verificador

Política global fija del verificador (agregación, reglas no negociables, sondas, archivos de evidencia). 

| Parámetro | Tipo | Obligatorio |
|---|---|---|
| `target_id` | `str ` | sí |

## Ejemplo de argumentos

```json
{
  "target_id": "demo"
}
```

## Resultado y decisión

Consulta la agregación y las condiciones que limitan una decisión. No cambia la configuración.

Distingue reglas fijas y opciones de perfil. El resultado no acredita una ejecución.

Si la herramienta no aparece, revisa el perfil y vuelve a conectar el cliente. Ante un rechazo verifica el objetivo, los identificadores, los permisos y las entradas. No sustituyas una observación ausente por un resultado favorable.

Implementación en `src/verificador_mcp/server.py`.
