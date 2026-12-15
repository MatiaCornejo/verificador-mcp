# Seguridad

## Versiones con soporte

| Versión | Soporte |
|---|---|
| 1.0 | Sí. Ver [CHANGELOG](CHANGELOG.md). |

## Cómo informar una vulnerabilidad

No abras un issue público. Repórtalo en privado: abre un *security advisory* desde la pestaña **Security** del repositorio, o escribe a matia.cornejo@sansano.usm.cl. Incluye la versión, los pasos para reproducir con datos sintéticos, el efecto esperado y el observado, y si afecta a la imagen, al perfil o a los montajes.

No incluyas datos personales reales, secretos ni informes con datos de usuarios. Si necesitas mostrar un registro, anonimízalo.

## Alcance

Incluye el servidor, la CLI, la imagen Docker, los perfiles y la gestión de informes. No incluye los hallazgos sobre las aplicaciones que el verificador inspecciona, ni los fallos de Docker o del cliente MCP.

## Propiedades que deben mantenerse

El contenedor corre sin red en la superposición `offline`, con el sistema de archivos de solo lectura, sin capacidades de Linux, con usuario sin privilegios y sin montar el socket de Docker. Los montajes del proyecto son de solo lectura, salvo `reports`. Cualquier cambio debe conservarlas.

## Plazo de divulgación

El plazo depende de la capacidad del equipo y no supera los 180 días desde la recepción del reporte. La publicación se coordina después de corregir.
