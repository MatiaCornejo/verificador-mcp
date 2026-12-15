# Los doce módulos sobre la demo

Ejecución real de cada módulo con `verificador-cli` en Docker, sobre los datos sintéticos de `examples/demo`. Los GIF muestran la salida tal como la devuelve el verificador.

La demo solo incluye evidencia para M02. Los demás módulos quedan en `inconclusive`, `review_required` o sin ejecutar porque falta material. Es lo esperado: un caso sin evidencia nunca cuenta como aprobado. Para verlos con evidencia completa, sigue la [guía de configuración](../GUIA_CONFIGURACION.md).

| Módulo | Resultado técnico | Casos ejecutados | Hallazgos | Estados de los casos | Salida |
|---|---|---|---|---|---|
| M01 | `review_required` | 7 de 7 | 3 | passed 4, review_required 2, inconclusive 1 | ![M01](modulos/modulo-M01.gif) |
| M02 | `fail` | 5 de 5 | 2 | passed 3, review_required 1, failed 1 | ![M02](modulos/modulo-M02.gif) |
| M03 | `inconclusive` | 0 de 5 | 0 | not_executed 5 | ![M03](modulos/modulo-M03.gif) |
| M04 | `inconclusive` | 0 de 5 | 0 | not_executed 5 | ![M04](modulos/modulo-M04.gif) |
| M05 | `review_required` | 4 de 11 | 1 | not_executed 7, passed 3, review_required 1 | ![M05](modulos/modulo-M05.gif) |
| M06 | `inconclusive` | 0 de 5 | 0 | not_executed 5 | ![M06](modulos/modulo-M06.gif) |
| M07 | `inconclusive` | 0 de 5 | 0 | not_executed 5 | ![M07](modulos/modulo-M07.gif) |
| M08 | `inconclusive` | 0 de 6 | 0 | not_executed 6 | ![M08](modulos/modulo-M08.gif) |
| M09 | `review_required` | 2 de 8 | 1 | not_executed 6, review_required 1, passed 1 | ![M09](modulos/modulo-M09.gif) |
| M10 | `inconclusive` | 1 de 4 | 1 | not_executed 3, inconclusive 1 | ![M10](modulos/modulo-M10.gif) |
| M11 | `inconclusive` | 1 de 6 | 0 | not_executed 5, passed 1 | ![M11](modulos/modulo-M11.gif) |
| M12 | `inconclusive` | 0 de 5 | 0 | not_executed 5 | ![M12](modulos/modulo-M12.gif) |

Los identificadores de informe cambian en cada ejecución.
