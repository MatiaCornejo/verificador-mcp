# Decisiones de integración

- **Código único.** El árbol src es la fuente de ambas etapas de Docker. Los contratos y los catálogos se regeneran en temporal.
- **Catálogo único.** Se conserva catalogs/CATALOGO_VALIDACIONES_MCP.json y se migran las referencias de pruebas que apuntaban a la raíz.
- **C12 y M03.** El catálogo de mantenimiento incorpora M03 al control C12. Es el único cambio semántico detectado en el JSON principal frente al original. **Aprobado el 15 de diciembre de 2026 por Matia Cornejo.** Fundamento: C12 (seguridad y eficacia, arts. 14 quinquies y 14 septies) exige medidas según el riesgo; la protección de datos en entornos de prueba es una de ellas (ISO/IEC 27002 8.33). Es coherente con la ficha F10 de C12 y con los puntos F03.I05 y F10.I03, que ya usan M03. Un fallo de M03 afecta al resultado de C12.
- **Límites aceptados de la v1.0.** Aprobados el 15 de diciembre de 2026 por Matia Cornejo. Se declaran como límites y no como cobertura:
  - **Móvil y escritorio:** las 22 superficies no tienen conector de dispositivo. Se evalúan con manifiestos y evidencia aportada.
  - **M04-V30:** el modo `isolated_test` no ejecuta una autenticación real con usuarios sintéticos. El informe bloquea la aprobación y muestra la prueba pendiente.
  - **Subcriterios sin cubrir:** 21 subcriterios GAP de propiedades I quedan `unsupported` y 22 subcriterios de escenarios P quedan `not_covered`.
  - **C25:** se cubre con reglas genéricas, sin un predicado propio de elegibilidad de datos económicos.
  - **Sondas sin el kind de su regla:** las sondas no producen `rectification`, `portability`, `geolocation`, `deferred_job` ni `redirect`. Las reglas `M07.RECTIFICATION_OVERWRITTEN`, `M07.PORTABILITY_INCOMPLETE`, `M08.GEOLOCATION_EXCEEDS_PURPOSE`, `M09.DEFERRED_RESTRICTION` y `M10.REDIRECT_TO_FOREIGN_DESTINATION` se evalúan sobre evidencia aportada hasta la versión 1.1.
- **Criterios de cierre de la v1.0.** Aprobados el 15 de diciembre de 2026 por Matia Cornejo:
  - **Ausencia de observación:** una regla sin la observación necesaria devuelve `inconclusive` y nunca `passed`. Corrige los pases vacuos de M05, M06, M07, M08, M09, M10, M11, M02 y M12.
  - **Defecto observado:** si una regla observa un defecto, devuelve `failed` aunque falte otra observación. No se oculta un fallo demostrado.
  - **`M05.MATRIX_NOT_COVERED`:** la combinación sin caso y la diferencia de dimensiones devuelven `review_required`. Es una excepción deliberada al SPEC §8.3, que indica `inconclusive`. Motivo: qué combinaciones deben probarse lo fija el operador, y una combinación sin cubrir exige revisión humana. La matriz vacía o ambigua sigue en `inconclusive`.
  - **M06 retención y clave KMS:** si el operador exige `retention_days` o `kms_key` y el caso no los declara, el resultado se mantiene en `failed` como criterio conservador (fijado en M06-V14).
  - **Versiones de detector:** cada módulo con comportamiento modificado sube su versión. `verify_remediation` considera no comparables los informes de versiones distintas. El producto se mantiene en 1.0.
  - **Código fuente:** se distribuye en `fuente/` dentro del ZIP mientras no exista un repositorio público.
- **Evidencia histórica.** Los documentos de validación recuperados se conservan como antecedentes. Para comparaciones nuevas se exige JUnit de la campaña ejecutada y una huella de imagen.
- **Identidad del producto.** Se mantiene 1.0 y se nombran pruebas según función. Los formatos de protocolo, los módulos y documentos normativos conservan sus identificadores técnicos.
- **Separación de entregas.** El traslado privado contiene fuentes y pruebas. Una distribución de usuario requiere una solicitud independiente y una selección explícita.

