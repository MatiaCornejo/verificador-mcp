# Casos de uso

Los cuatro casos siguientes usan la misma demo. Para ver los doce módulos, uno por uno, consulta [los doce módulos sobre la demo](modulos.md).

Cuatro situaciones habituales, ejecutadas el 15 de diciembre de 2026 con el Verificador MCP 1.0 en Docker, sin red y con los datos sintéticos de `examples/demo`.

Los resultados provienen de ejecuciones reales del MCP. Los identificadores de informe son los de la ejecución de referencia; tu ejecución generará otros. Las pantallas marcadas como extracto o resumen muestran solo parte de la respuesta. Las líneas con `docker` o `cat` son comandos de consola; las que muestran solo el nombre de una herramienta, como `plan_verification`, son llamadas al servidor MCP.

| Caso | Pregunta que responde | Resultado en la demo |
|---|---|---|
| [1. Dato personal en los logs](#caso-1) | ¿Mi aplicación registra datos que no debería? | `fail` |
| [2. Primera revisión](#caso-2) | ¿Qué puedo comprobar y qué me falta? | `blocked` |
| [3. Corregir y comprobar](#caso-3) | ¿La corrección funcionó? | M02 `pass`, cierre pendiente |
| [4. Falta de evidencia](#caso-4) | ¿Qué pasa si no aporto pruebas? | `inconclusive` |

<a id="caso-1"></a>
## 1. Detectar un dato personal en los logs

**Problema.** Una función envía el correo del cliente al registro de la aplicación.

![M02 detecta un dato personal en los logs](img/01-dato-en-logs.gif)

```bash
docker exec verificador-mcp verificador-cli M02 --profile /work/target.toml --scope qa --reference demo --evidence qa
```

| Regla | Estado | Ubicación | Origen |
|---|---|---|---|
| `M02.CANARY_LEAK` | Fallo técnico confirmado | `events.jsonl:1` | Evidencia aportada |
| `M02.PERSONAL_DATA_IN_LOG_CALL` | Requiere revisión humana | `profile.py:7` | Inspección del código |

**Cómo leerlo.** El marcador sintético apareció en un log donde está prohibido. La señal del código indica la línea que conviene revisar. El fallo es deliberado en la demo.

<details><summary>Ver capturas fijas</summary>

![Resultado de M02](img/01-dato-en-logs-1.png)
![Hallazgos de M02](img/01-dato-en-logs-2.png)

</details>

Informe `fc6be1fb-d87b-427e-a46e-c7761ccd027d`

<a id="caso-2"></a>
## 2. Hacer la primera revisión de una aplicación

**Problema.** No sabes qué módulos puedes evaluar ni qué información falta.

![Plan y análisis de los doce módulos](img/02-primera-revision.gif)

> Usa privacidad. Llama a `plan_verification` y después a `analyze_project_compliance` con target_id demo, scope_id qa, reference_set_id demo y evidence_set_id qa. Separa fallos, pendientes y casos sin ejecutar. No modifiques archivos.

| Aprobados | Fallidos | Por revisar | Inconclusos | Sin ejecutar |
|---:|---:|---:|---:|---:|
| 10 | 1 | 5 | 2 | 52 |

**Cómo leerlo.** La decisión es `blocked`: hay un fallo en M02 y ningún módulo obtuvo `pass`. Los 52 casos sin ejecutar no son defectos, son comprobaciones pendientes.

<details><summary>Ver capturas fijas</summary>

![Plan por módulo](img/02-primera-revision-1.png)
![Resultado agregado](img/02-primera-revision-2.png)

</details>

Informe `7c0f2a6a-8adc-4030-9c94-2d626999b274`

<a id="caso-3"></a>
## 3. Corregir un hallazgo y comprobarlo

**Problema.** Quieres corregir el caso 1 y demostrar que el dato ya no llega al log.

![Corrección y comparación de informes](img/03-corregir-y-comprobar.gif)

1. `get_remediation` propone los pasos. No modifica el código.
2. En una copia de la demo se registra una referencia opaca en lugar del correo.
3. Se ejecuta la función corregida con datos sintéticos para obtener un log nuevo.
4. Se actualizan en la referencia la revisión, las huellas y la ventana de observación.
5. Se repite M02 y se comparan los informes con `verify_remediation`.

| | Antes | Después |
|---|---|---|
| Resultado de M02 | `fail` | `pass` |
| Casos aprobados | 3 de 5 | 5 de 5 |

**Cómo leerlo.** M02 ya no encuentra el marcador, pero `verify_remediation` responde `baseline_changed` por `CRITERIA_CHANGED`: la ventana de observación cambió entre ambos informes. El cierre sigue pendiente de una persona.

**Un detalle útil.** Antes del paso 4, M02 dio `inconclusive` porque el evento nuevo quedaba fuera de la ventana declarada. El verificador no aprobó un log que no podía situar en el periodo revisado.

<details><summary>Ver capturas fijas</summary>

![Sugerencia y cambio](img/03-corregir-y-comprobar-1.png)
![Resultado y comparación](img/03-corregir-y-comprobar-2.png)

</details>

Informes `fc6be1fb-d87b-427e-a46e-c7761ccd027d` (antes) y `82b89ec8-8e2a-4e84-9547-90cd685950ca` (después)

<a id="caso-4"></a>
## 4. Entender la falta de evidencia

**Problema.** Ejecutas M07, sobre derechos de las personas, sin aportar `rights-cases.json`.

![M07 sin evidencia](img/04-sin-evidencia.gif)

**Cómo leerlo.** Los cinco casos quedan en `not_executed` con el motivo `EVIDENCE_NOT_PROVIDED`, y el módulo en `inconclusive`. Una lista de hallazgos vacía no significa que el control funcione. Aporta la evidencia y repite el módulo.

<details><summary>Ver capturas fijas</summary>

![Resultado de M07](img/04-sin-evidencia-1.png)
![Casos de M07](img/04-sin-evidencia-2.png)

</details>

Informe `85a1e4d6-784b-49bc-9c26-cb0d12caaea0`

## Límites

Los ejemplos usan datos sintéticos y no acreditan el cumplimiento de una aplicación real. Todos los informes conservan `legal_conclusion: not_determined`. La valoración jurídica y la decisión de cierre corresponden a las personas responsables.
