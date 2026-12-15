# Glosario

Términos de los informes y de la documentación, tal como los usa el verificador. No son definiciones jurídicas.

| Término | Significado |
|---|---|
| Módulo (M01–M12) | Verificación técnica con informe propio. El agregado los reúne. |
| Control (C01–C27) | Agrupación técnica que relaciona reglas con requisitos de referencia. |
| Ficha (F01–F10) y punto | Lista de comprobaciones por área. Un punto tiene un identificador como `F04.I06`. |
| Regla | Condición concreta que evalúa un módulo, por ejemplo `M02.CANARY_LEAK`. |
| Caso | Aplicación de una regla a una ubicación o muestra. Tiene estado y origen. |
| Referencia | Criterios aprobados por el operador, a nivel organización o proyecto. |
| Evidencia aportada | Archivos o resultados de pruebas que alguien ejecutó y entregó (`provided_report`). |
| Inspección estática | Lectura directa de código, esquemas o configuración (`static_inspection`). |
| Ejecución propia | Prueba que realiza el propio verificador (`executed_by_verifier`). Solo en modo de ensayo aislado. |
| Canario | Valor sintético introducido en los datos de prueba para comprobar que no llega a destinos prohibidos. |
| Sink | Destino de salida declarado en la referencia, como un log o una exportación, donde no deben aparecer ciertos datos. Se aporta como archivo. |
| Ventana | Intervalo de tiempo de una muestra. Solo se evalúan los eventos dentro de él. |
| Revisión (`artifact_revision`) | Identificador del artefacto examinado. |
| Huella | Sha256 que permite comprobar que la referencia, la evidencia o el código no cambiaron (`artifact_digest`, `evidence_digests`). |
| Sonda | Prueba activa contra un objetivo de ensayo. Está deshabilitada por defecto. |
| Estado de caso | `passed`, `failed`, `review_required` (requiere criterio humano), `inconclusive` (falta una observación), `not_executed` (sin entradas), `unsupported` y `not_authorized` (el perfil lo impide). |
| Resultado técnico | `pass`, `fail` o `inconclusive`. Nunca equivale a cumplimiento. |
| Decisión | `blocked` o `ready_for_review`. `automatic_closure` vale siempre `false`. |
| Conclusión jurídica | `not_determined`. El verificador no emite juicio legal. |
| Remediación | Propuesta de acción (`get_remediation`). No se aplica sola. |
| `baseline_changed` | En `verify_remediation`, indica que cambió el criterio y que la diferencia no se puede atribuir a la corrección. |
