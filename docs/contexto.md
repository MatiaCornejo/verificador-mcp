> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Contexto · Remediación contextual por componente

**Entrega experimental del 13 de diciembre de 2026.** Esta copia amplía Remediación. Conserva las 22 herramientas base y las cinco consultas de remediación bajo configuración. El contrato rem/1.0 añade nuevos campos de contexto. Si el cliente utiliza modelos de salida cerrados, actualizarlo con los diez JSON Schema de schemas/remediation/v1 antes de migrar.

[Resultado real de la demostración](contexto-DEMO.json) · [Validación](contexto-PRUEBAS.md) · [Flujo de Remediación](remediacion-ESTADO.md)

## Qué cambia para el desarrollador

Un mismo hallazgo M04.FAST_HASH tiene dos recomendaciones diferentes en la muestra. En api/users.py se identifica la función Account.save y se propone revisar el modelo de usuarios de Django. En backend/src/a.ts se propone separar tipos de entrada y persistencia e inyectar el servicio de identidad de NestJS. No se recomienda Jest por el mero hecho de que esté declarado en frontend/package.json.

| Evidencia del ejemplo | API | Servicio |
|---|---|---|
| Localización | api/users.py, línea 4 | backend/src/a.ts, línea 1 |
| Lenguaje | Python | TypeScript |
| Manifiesto asociado | api/requirements.txt | backend/package.json |
| Framework declarado | Django | NestJS |
| Versión | 5.1.2 fijada y admitida por el perfil sintético | Sin determinar. El manifiesto contiene un rango |
| Pruebas sugeridas | pytest | Vitest |
| Nivel | L5 | L3 |

La selección de versiones en este ejemplo demuestra el funcionamiento del motor. No constituye una recomendación de usar una versión determinada. El ejemplo contiene fragmentos defectuosos intencionales para provocar el hallazgo. El verificador los lee como datos y no importa sus dependencias.

## Demostración repetible

Desde la carpeta mcp-contexto en PowerShell. Usar Python 3.13 con un entorno virtual separado. Las bibliotecas de la aplicación de muestra no se instalan.



Ejecutar `bash scripts/dev.sh demo-contexto` para la demostración de contexto sintético dentro de Docker. Para conservar informes del servicio de usuario configurar un directorio persistente según el README.

1. Invocar validate_password_storage con target_id=contexto-demo, scope_id=demo, reference_set_id=demo.
2. Invocar generate_remediation_plan con los mismos identificadores de objetivo y alcance y report_ids=[UUID del informe]. Filtrar tareas por component e identificar las ocurrencias por item_id.
3. Consultar get_remediation y suggest_code_changes con target_id, scope_id, report_id e item_id. stack_id opcional permite pedir el lenguaje o el framework detectado. Una petición incompatible devuelve orientación general.
4. Llamar generate_remediation_tests con los mismos argumentos de selección y format=native_outline. La respuesta incluye diseños declarativos, tecnología y una plantilla si hay un corredor compatible. Los campos de la plantilla deben conectarse al código de ensayo del operador.
5. Si se dispone de otro informe, comparar A y B mediante verify_remediation. Las diferencias fuera de la selección permanecen visibles. Consultar la sección de comparación antes de interpretar los recuentos.

## Configurar un proyecto propio

Añadir estas opciones en la raíz del perfil TOML del operador, antes de cualquier sección de tabla. Sustituir los ejemplos por la política de versiones revisada para el proyecto. No tomar una versión aprobada del repositorio examinado.

```toml
remediation_enabled = true
require_bound_evidence = true
remediation_versions = { django = ["5.1.2"] }
```

La consulta de orientación requiere una revisión fijada con artifact_digest verificado respecto de la referencia autorizada. Si no coincide o la ejecución queda incompleta, la respuesta solicita restablecer el contexto. Las consultas no ejecutan sondas, no editan el código y no convierten una acción propuesta en una reparación acreditada.

### Escala de contexto

| Nivel | Qué lo respalda | Qué queda pendiente |
|---|---|---|
| L0 | Solo criterio general o fuente sin localizador admisible | Pedir el contexto del componente |
| L1 | Plataforma declarada por el caso | Ubicar archivo y tecnología |
| L2 | Lenguaje del archivo inspeccionado y localización | Verificar dependencia aplicable |
| L3 | Manifiesto próximo con una única tecnología compatible identificable | Verificar uso efectivo y versión desplegada |
| L4 | Versión exacta declarada y admitida por el perfil | Confirmar el punto de integración |
| L5 | Lo anterior más símbolo Python e importación del framework observada en el mismo archivo | Comprobar que la ruta usa el framework y el comportamiento es correcto |

El nivel expresa la evidencia disponible y sus límites. El campo level de la propuesta mantiene los valores antiguos general, contextual o not_applicable. El nivel L0–L5 está en technology.level. Una declaración de dependencia no demuestra ejecución. Un import en el archivo tampoco demuestra que la función lo utilice. Ningún nivel equivale a una decisión de cumplimiento.

### Resolución del ámbito

- Solo se procesan casos estáticos failed o review_required con una referencia única de archivo y línea que corresponda a bytes efectivamente inspeccionados. No se busca una ruta dentro del texto libre del hallazgo.
- El archivo se identifica por ruta relativa, línea y SHA-256. Para Python se usa el árbol sintáctico de archivos de hasta 512.000 bytes. Los demás lenguajes se localizan por archivo y línea.
- Se asciende desde el archivo hasta el primer directorio con marcador de proyecto reconocido. Se detiene el ascenso aun si el manifiesto es ilegible. Se evita atribuir a un componente dependencias declaradas únicamente por un hermano. Si un subproyecto carece de marcador propio puede recibir el manifiesto del ancestro. Separar las raíces cuando esa relación no sea válida.
- Límites del análisis adicional: 16 manifiestos por directorio, 512 KiB por manifiesto, 4 MiB acumulados y 1.000 ubicaciones únicas por ejecución. La ausencia de datos suficientes reduce la especificidad. No se realiza una inspección global de frameworks instalados ni se resuelven dependencias transitivas.
- El expediente almacena technology_by_case dentro de context.json. El sello existente incluye ese archivo. La huella del repositorio vuelve a comprobarse tras resolver las ubicaciones. Una modificación posterior no cambia el contexto de un informe guardado. Las huellas locales no acreditan la autoría.
- Los informes Remediación sin metadatos de tecnología se mantienen en orientación general o de plataforma. No se relee el árbol actual para completar el pasado. Los informes anteriores a REM sin índice siguen requiriendo una ejecución nueva.

### Guías y plantillas disponibles

Las 136 reglas se relacionan con una familia de acción por módulo. Esto no equivale a disponer de 136 guías específicas de cada tecnología. Las adaptaciones de lenguaje se concentran en M04.FAST_HASH, M04.REVERSIBLE_PASSWORD y M04.PARAMETERS_BELOW_BASELINE. El catálogo reconoce Python, Java, Kotlin, JavaScript, TypeScript, PHP, Go, Ruby, Rust, Swift, Dart y C#. Se probó la selección de los doce con M04.FAST_HASH. La detección sigue dependiendo de los patrones reconocidos por el módulo.

También hay pasos localizados para M02.PERSONAL_DATA_IN_LOG_CALL, M05.NO_SECURITY_DECLARED y M11.EMBEDDED_SECRET. Un candidato pendiente de revisión recibe una formulación condicional. No aplicar esos cambios sin comprobar la ocurrencia.

El registro inicial de frameworks cubre señales de Django, FastAPI, Flask, NestJS, Express, React, Next.js, Laravel, Symfony, Spring, Ktor, Gin, Rails, Flutter, Actix y ASP.NET. La presencia en el registro no constituye validación de todas las versiones. La extracción de versiones exactas es parcial y conservadora. Por ejemplo, un rango npm no se convierte en versión resuelta. No se interpreta un lockfile como prueba de ejecución.

| Señal | Comportamiento |
|---|---|
| AMBIGUOUS_FRAMEWORK | Mantener orientación de lenguaje |
| AMBIGUOUS_TEST_RUNNER | Devolver diseños sin elegir una plantilla nativa |
| VERSION_UNRESOLVED | No informar una versión exacta. Si el perfil exige versión aprobada, omitir la variante de framework |
| VERSION_NOT_APPROVED | No utilizar la variante de ese framework |
| MANIFEST_UNAVAILABLE | Mantener solo la información que respalda el archivo |
| STACK_NOT_EVIDENCED | No inferir la tecnología solicitada por el cliente |
| NO_COMPATIBLE_RUNNER | Entregar escenarios sin plantilla nativa ejecutable |

format=cases entrega diseños. format=pytest_outline conserva la plantilla explícita de Remediación. format=native_outline elige entre pytest, Jest, Vitest, Mocha, PHPUnit, JUnit y flutter_test si el manifiesto aporta una señal. Para otros corredores se mantiene el diseño declarativo. Las plantillas de ejemplo requieren fixtures y un oráculo independiente. El servidor no ejecuta las plantillas generadas.

### Comparación y límites operativos

La comparación conserva los escenarios de credenciales de Remediación. Para observaciones estáticas puede asociar una misma regla, origen, plataforma, componente, archivo y símbolo Python aun si cambia el número de línea. Repeticiones ambiguas, cambio de framework o desaparición del caso impiden atribuir una reparación. La coincidencia de símbolos sirve para observar persistencia. No acredita una corrección por ausencia de hallazgo. automatic_closure sigue en false.

### Continuidad para la siguiente sesión

1. Tomar esta copia como punto de partida y reproducir scripts/demo_contexto.py y las pruebas. Preservar Remediación como referencia.
2. Añadir soporte para importaciones y símbolos de los demás lenguajes con los lectores de readers/code. Una entrada de catálogo debe incluir un caso compatible, otro incompatible y uno con evidencia insuficiente.
3. Separar versión declarada, resuelta y desplegada. Incorporar manifiestos de construcción acreditados y variantes revisadas por versión antes de recomendar modificaciones de API específicas.
4. Agregar oráculos positivos por ubicación y generadores de pruebas con fixtures reales del proyecto autorizado. Mantener revisión humana cuando haya más de una interpretación.
5. Completar las pruebas de plataforma y los pendientes de confianza indicados en [la entrega anterior](remediacion-ESTADO.md). No activar el cierre automático hasta superar esas condiciones.

