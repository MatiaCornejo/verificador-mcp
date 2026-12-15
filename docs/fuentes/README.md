# Procedencia de las fuentes

La Ley 21.719 es el eje de la investigación. La selección de disposiciones y su aplicabilidad requieren revisión humana. Consulta [normativa](../normativa/README.md) para los antecedentes de la ley y sus transformaciones. Los documentos ISO y OWASP se conservan con su edición y función original. No interpretar los apuntes locales como reproducción íntegra de una norma.

- `tesis/propuesta_07.tex` y `tesis/include/marco_conceptual.tex` son los dos insumos referenciados por el catálogo. Se preservan los bytes de origen para verificar su huella. Este subconjunto no pretende compilar el proyecto Overleaf completo.
- `../../compliance-security/` contiene 484 archivos de referencia locales, incluidos imágenes y recursos. El manifiesto origen.sha256 fija los archivos de esa colección, las fuentes de tesis y docs/normativa.
- `../../catalogs/standards/MANIFEST.json` fija ocho catálogos derivados. El generador conserva MASVS 2.1.0 y TCASVS 5.0.2 como instantáneas externas con sus commits. No sustituirlas por la carpeta MASVS 2.0. Una actualización externa requiere un cambio explícito y trazable, fuera de la campaña sin red.
- `../../catalogs/normativa.json` y `../../catalogs/CATALOGO_VALIDACIONES_MCP.json` son entradas del servidor. La referencia principal mantiene F01–F10, 112 puntos y C01–C27.

Antes de aceptar nuevos materiales, registrar procedencia, edición, fecha de revisión, huella, licencia o restricciones, motivo y responsable. Contrastar el cambio en criterios y pruebas. Volver a producir las huellas solo después de la revisión. No publicar esta colección con la distribución de usuario.
