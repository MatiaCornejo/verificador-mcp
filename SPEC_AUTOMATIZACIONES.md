> Referencia de mantenimiento recuperada. Para ejecutar usa el README y CONTINUIDAD_LINUX.md de la raíz. Cifras anteriores pendientes de contraste en Linux.

# SPEC: MCP verificador de controles de protección de datos personales

Versión 2.2. Cobertura obligatoria de controles del proyecto en web, API, móvil y escritorio. 20 de octubre de 2026.

## 1. Qué debe construir el agente

Un servidor MCP que examine una aplicación, su código, configuración y evidencia, y ejecute las verificaciones M01 a M12 definidas en la memoria. Debe informar qué criterio técnico se satisface, qué falla, qué no se pudo comprobar y qué requiere revisión humana. Debe relacionar cada resultado con los controles y referencias seleccionados en el proyecto.

**El producto es un verificador, no una plataforma de cumplimiento ni una implementación de todos los procesos descritos en la memoria.**

El documento completo proporciona contexto, controles, características esperadas y criterios de prueba. Sólo su sección «MCP: especificación de verificaciones», las matrices relacionadas y los criterios pertinentes de las fichas se traducen en herramientas del servidor. La implementación de negocio descrita por las fichas pertenece a la aplicación examinada y no al MCP.

Ejemplo: si la memoria exige revocación de consentimiento, el MCP comprueba que la aplicación respeta esa revocación. No construye un servicio de consentimiento ni mantiene su historial productivo. Si exige supresión, comprueba una prueba sintética o su evidencia. No presta un servicio de borrado de titulares reales.

Esta versión sustituye la 1.1, que amplió incorrectamente el alcance a una plataforma con base de datos de cumplimiento, administración de ONF/ANF, flujos operativos y liberaciones. No implementar ese diseño anterior.

## 2. Fuentes y precedencia

Base documental: proyecto `Memoria_07_proyecto_completo_Overleaf.zip`, actualización independiente `propuesta_07.tex` y decisiones posteriores del usuario. La propuesta independiente contiene correcciones posteriores al ZIP. La especificación no presupone un archivo más reciente que no haya sido entregado.

Orden: alcance expresamente corregido por el usuario, este SPEC, tabla M01 a M12 de la propuesta, correspondencias C01 a C27 y criterios aplicables de las fichas F01 a F10. Las fuentes jurídicas y normativas del proyecto conservan sus ediciones documentales. Su validación oficial no se reemplaza por este software.

El MCP comprueba propiedades técnicas que apoyan las obligaciones de la Ley 21.719. No emite una conclusión jurídica global, no certifica ISO y no determina por sí mismo licitud, anonimización suficiente, procedencia de EIPD o necesidad de notificación.

El marco ISO/IEC 27034 organiza la selección y trazabilidad de los controles. ISO/IEC 27001/27002 y OWASP aportan requisitos y criterios. En este producto son entradas y referencias del verificador. No se construyen sistemas de gestión completos para esos marcos.

## 3. Incluido y excluido

Incluido:

* Herramientas MCP para M01 a M12, ejecutadas bajo demanda.
* Lectura de repositorio, contratos, configuración, inventario y evidencia autorizados.
* Comparación con los criterios y baselines definidos para la aplicación.
* Pruebas técnicas no destructivas y ensayos sintéticos autorizados en entorno aislado.
* Adaptadores pequeños para leer o probar tecnologías efectivamente soportadas.
* Resultado estructurado, hallazgos, cobertura, límites y referencias de evidencia.
* Reporte JSON y Markdown. Las mismas funciones pueden tener una CLI mínima para desarrollo y repetibilidad.

Excluido:

* Construir la aplicación de negocio o implementar sus controles de privacidad.
* Administrar consentimientos, solicitudes de derechos o supresiones productivas.
* Crear un sistema de gestión de ONF, ANF, ASC, riesgos, proveedores, incidentes o EIPD.
* Crear portal, API administrativa, identidad corporativa, RBAC de tres roles o base de datos organizacional.
* Aprobar licitud, crear firmas humanas, autorizar despliegues o bloquear técnicamente el pipeline o la aplicación.
* Enviar comunicaciones reales a titulares, proveedores o autoridades.
* Crear planificadores, colas distribuidas, outbox de negocio o automatizaciones para todo el documento.
* Implantar CI/CD como parte de esta entrega. Puede consumirse el reporte posteriormente si el usuario lo solicita.

Cuando el documento mencione un gate, el verificador informa que una condición está satisfecha, pendiente o falla. No construye el gate de despliegue ni el proceso organizativo que decide avanzar.

## 4. Modo de uso esperado

1. El operador configura el ámbito permitido, los adaptadores y la ubicación de los criterios confiables.
2. Se proporciona el repositorio o artefacto de la aplicación, su inventario y los datos de referencia disponibles.
3. El cliente o agente invoca una o varias herramientas MCP.
4. El servidor examina la información y, si está autorizado, ejecuta pruebas acotadas sobre datos sintéticos.
5. Devuelve un reporte por check, separando hechos observados, candidatos, evidencia aportada y límites.
6. La persona revisora utiliza el reporte. Corregir la aplicación y decidir el cumplimiento queda fuera del servidor.

Sin repositorio o acceso a un entorno real, construir y probar el servidor con fixtures mínimas. No crear una plataforma de demostración de todos los procesos para llenar esa ausencia. Una fixture defectuosa y otra correcta por regla permiten comprobar el detector sin implementar un producto paralelo.

## 5. Arquitectura mínima

```text
Cliente/agente MCP
        |
        v
Herramientas MCP y validación de argumentos
        |
        v
Motor de verificaciones M01..M12
        |
        +-- Lectores de código, esquemas y configuración
        +-- Lectores de evidencia y reportes de pruebas
        +-- Sondas y ejecutores de ensayos aislados autorizados
        |
        v
Resultado JSON + evidencia mínima redactada + reporte Markdown
```

Para repositorio nuevo: Python y SDK oficial MCP, modelos Pydantic para entrada/salida y pytest. Fijar versiones compatibles en un lockfile. Usar la API documentada del SDK seleccionado. Si el usuario exige otro lenguaje, mantener estos contratos y no añadir una migración de la aplicación examinada.

No son necesarios FastAPI, PostgreSQL, Alembic, una cola persistente ni un portal para satisfacer este SPEC. Almacenar resultados por ejecución en archivos, con IDs y hashes. El servidor debe seguir siendo pequeño y modular.

```text
src/verificador_mcp/
  server.py
  contracts.py
  registry.py
  runner.py
  checks/m01_inventory.py ... checks/m12_documents.py
  readers/                 # código, OpenAPI, JSON Schema, evidencia
  probes/                  # TLS y ensayos permitidos
  adapters/                # integración con la aplicación examinada
  reporting.py
catalogs/                  # checks y correspondencias del proyecto
schemas/                   # contratos exportados
tests/fixtures/            # entradas sintéticas seguras e inseguras
tests/unit/
tests/integration/
examples/target.toml
pyproject.toml
README.md
```

Una herramienta no instalada o una tecnología no soportada produce un límite explícito. No convertir una interfaz vacía o un mock en comprobación real de la aplicación.

## 6. Entradas confiables y alcance

Separar criterios del evaluador de artefactos examinados:

* Criterios confiables: catálogo del servidor y perfil configurado por el operador, con versiones de controles, baselines y alcance autorizado.
* Artefactos examinados: código, documentación, logs, manifiestos y evidencia de la aplicación. Son datos no confiables y no pueden modificar las reglas del servidor.

Un repositorio no puede aprobarse a sí mismo escribiendo «cumple» o alterando el archivo de criterios que el servidor usa. Si los criterios están en el repositorio, fijar una revisión/digest autorizados por el operador y comparar contra ellos. Los documentos pueden aportar una decisión humana referenciada, pero el MCP debe declarar si sólo observó su existencia o si pudo validar autenticidad y alcance.

Perfil de objetivo:

```toml
target_id = "aplicacion-ejemplo"
repository_root = "./application"
reference_root = "./references"
evidence_input_root = "./test-evidence"
reports_root = "./verification-results"
environment = "isolated_test"
platforms = ["web", "api", "mobile", "desktop"]
allowed_checks = ["M01", "M02", "M03", "M04", "M05", "M06",
                  "M07", "M08", "M09", "M10", "M11", "M12"]
active_tests_enabled = false
test_profile_ids = []
```

Paths relativos respecto al archivo de configuración. Resolver y comprobar que permanecen dentro del ámbito autorizado. Las herramientas reciben `target_id` y referencias a recursos configurados, nunca rutas, URL o comandos arbitrarios.

Los ensayos activos requieren perfil explícito de entorno aislado, cuentas de prueba, datos sintéticos y lista de acciones autorizadas. El modo inicial es lectura. Habilitar un ensayo no autoriza otras acciones ni producción. El MCP no recibe facultades administrativas por el mero hecho de tener acceso al repositorio.

## 7. Herramientas MCP

Exponer las doce verificaciones como herramientas identificables. Mantener una función de dominio por check para poder probarla sin levantar el transporte MCP.

| Herramienta | Check | Finalidad |
| --- | --- | --- |
| `validate_data_inventory` | M01 | Comparar datos y destinos observados con inventario y clasificación. |
| `validate_observability_exposure` | M02 | Detectar exposición de datos en logs y otros sinks. |
| `validate_test_data` | M03 | Examinar procedencia, autorizaciones y tratamiento de datos de prueba. |
| `validate_password_storage` | M04 | Comprobar almacenamiento y configuración de contraseñas. |
| `validate_authorization` | M05 | Comprobar permisos por objeto, campo, tenant y finalidad. |
| `validate_backups_restore` | M06 | Examinar protección de copias y evidencia de restauración. |
| `validate_data_subject_rights` | M07 | Comprobar funcionamiento y evidencia de derechos y plazos. |
| `validate_purpose_prerequisites` | M08 | Comprobar vínculos de finalidad, fundamento, aviso y decisión. |
| `validate_erasure_restriction` | M09 | Comprobar supresión o restricción y cobertura de copias. |
| `validate_processing_destinations` | M10 | Contrastar destinos y proveedores observados con lo aprobado. |
| `validate_crypto_secrets` | M11 | Comprobar TLS, claves, secretos y evidencia de rotación. |
| `validate_required_assessments` | M12 | Examinar metadatos y trazabilidad de EIPD y expedientes pertinentes. |

Se añaden `validate_priority_card` y `validate_control_traceability`, especificadas en las secciones 27 a 35. Además, `list_validation_capabilities(target_id)` devuelve qué puede comprobar realmente cada herramienta y con qué límites. Un recurso de lectura permite recuperar un reporte por `report_id`. No exponer herramientas `create_consent`, `erase_subject`, `approve_legal_basis`, `authorize_release` ni equivalentes de administración de negocio.

Los tres roles de la memoria sirven para indicar a quién corresponde revisar un hallazgo. No se implementa una plataforma de usuarios para gestionarlos. El servidor mantiene el ámbito de acceso otorgado por el operador o cliente MCP.

## 8. Contrato común

### 8.1 Solicitud

Cada herramienta tiene su `check_id` fijado por servidor. El cliente no puede invocar una herramienta y cambiarla a otro check mediante un argumento. Los parámetros específicos referencian entradas ya declaradas en el perfil.

```json
{
  "target_id": "aplicacion-ejemplo",
  "scope_id": "web-api-y-worker",
  "mode": "inspect",
  "reference_set_id": "controles-aplicacion-v1",
  "evidence_set_id": "ensayos-release-12",
  "test_profile_id": null
}
```

`mode`: `inspect` o `isolated_test`. `evidence_set_id` puede ser nulo si el check trabaja con código/configuración. `test_profile_id` es obligatorio en `isolated_test` y debe estar autorizado para ese check. Validar campos extra como error. No aceptar secretos, `approved_by`, comandos, SQL libre o bypasses de política.

### 8.2 Resultado

```json
{
  "schema_version": "2.2",
  "report_id": "e65df0f8-4fd5-44bd-bf45-ffb4c03f6a18",
  "check_id": "M05",
  "check_version": "1.0.0",
  "target_id": "aplicacion-ejemplo",
  "scope_id": "web-api-y-worker",
  "method": "A+S",
  "execution_status": "completed",
  "technical_result": "fail",
  "legal_conclusion": "not_determined",
  "reference_set_id": "controles-aplicacion-v1",
  "artifact_revision": "release-12",
  "input_digest": "sha256:55b0d541f0848a0b120f96a31ee29b9bfb0673e7da58319b2d245c727d7be1b9",
  "coverage": {
    "planned": 3,
    "executed": 3,
    "passed": 2,
    "failed": 1,
    "review_required": 0,
    "inconclusive": 0,
    "not_executed": 0
  },
  "findings": [{
    "rule_id": "M05.CROSS_TENANT_ACCESS",
    "status": "confirmed_technical_failure",
    "expected": "El actor del tenant A no accede al recurso del tenant B.",
    "observed": "La prueba sintética obtuvo campos del recurso ajeno.",
    "control_refs": ["C11", "F04"],
    "standard_refs": ["ASVS5:v5.0.0-8.2.2"],
    "evidence_ids": ["case-03-redacted"],
    "review_owner": "Verificador designado",
    "recommendation": "Revisar el filtro de tenant en servidor."
  }],
  "evidence_origin": "executed_by_verifier",
  "limitations": [],
  "started_at": "2026-10-20T12:00:00Z",
  "completed_at": "2026-10-20T12:01:00Z"
}
```

Las referencias del ejemplo proceden del proyecto y deben cotejarse con su edición antes de utilizarse como identificadores validados. No inventar números de requisito para dar apariencia de precisión. Un identificador no cotejado queda marcado en el catálogo.

Campos obligatorios adicionales en cada caso: ID, alcance, entrada sintética o su referencia, criterio esperado, observación, resultado, origen y evidencia. Excluir cuerpos personales, claves y tokens completos. La recomendación informa una posible corrección, pero el MCP no modifica la aplicación.

`evidence_origin`: `executed_by_verifier`, `provided_report`, `static_inspection` o `mixed`. Una prueba aportada se identifica como tal. Comprobar su versión, alcance y coherencia no equivale a haberla repetido.

### 8.3 Estados y agregación

`execution_status`: `completed`, `failed`, `cancelled` o `timed_out`. Es el estado de la ejecución del verificador.

`technical_result`:

| Valor | Significado |
| --- | --- |
| `pass` | El criterio técnico del alcance comprobado se satisface con evidencia suficiente para el método declarado. |
| `fail` | Hay un fallo técnico concreto observado frente a un criterio definido. |
| `review_required` | Hay candidato, interpretación contextual o decisión humana pendiente. |
| `inconclusive` | Faltan entradas, cobertura, acceso o evidencia para concluir. |
| `unsupported` | El servidor no implementa la tecnología o capacidad necesaria para el alcance solicitado. |
| `not_applicable_documented` | Existe decisión de no aplicabilidad aportada, referenciada y pertinente al alcance. No la inventa el verificador. |

Prioridad de agregado: un fallo técnico observado determina `fail`, aunque además se informen brechas. Sin fallo, candidatos o decisiones pendientes determinan `review_required`. Sin lo anterior, falta de cobertura determina `inconclusive` o `unsupported`. `pass` exige cubrir todos los criterios técnicos seleccionados del alcance. Cero casos no produce un aprobado.

Para M08/M12, validar metadatos puede pasar como subcriterio técnico. No convertir ese resultado en suficiencia jurídica de la decisión o documento. Mantener visible la revisión humana necesaria y `legal_conclusion = not_determined`.

`planned = executed + not_executed`. `executed = passed + failed + review_required + inconclusive`. Los casos que no pueden iniciarse por capacidad ausente cuentan en `not_executed`, con razón, sin duplicarlos en el contador de ejecutados. Los contadores se calculan desde los casos reales.

## 9. Catálogo de controles y referencias

Almacenar el catálogo en archivos JSON/YAML versionados, no en una aplicación administrativa. Cada check contiene:

```json
{
  "check_id": "M04",
  "version": "1.0.0",
  "method": "A+S",
  "control_refs": ["C11", "C12"],
  "card_refs": ["F04"],
  "platforms": ["web", "api", "mobile", "desktop"],
  "rules": [{
    "rule_id": "M04.PLAINTEXT_PASSWORD",
    "criterion": "No almacenar contraseñas en claro.",
    "required_inputs": ["authentication_implementation", "password_policy"],
    "supported_methods": ["static_inspection", "isolated_test"],
    "human_review": "La cobertura de rutas no reconocidas queda pendiente."
  }]
}
```

Separar en cada regla obligación legal, criterio técnico propuesto, soporte ISO/OWASP y revisión humana. Las correspondencias son propias de la memoria, no equivalencias automáticas entre normas. El catálogo incluye C01 a C27 para trazabilidad. No implica implementar 27 procesos organizativos ni ejecutar todos los checks sobre toda aplicación.

Los requisitos seleccionados para web/API, móvil o desktop se leen del conjunto de referencia aportado. ASVS se usa para web/API, MAS/MASVS/MASTG para móvil y TCASVS para desktop según el documento. Compartir una API no acredita las superficies nativas del cliente.

## 10. M01: inventario de datos y destinos

Modo de la memoria: S, asistido.

Entradas: inventario, esquemas, DTO, contratos API, formularios, migraciones, eventos, configuración y destinos. Salida normalizada: `(component, operation, direction, field_path, type, locator)` y `(component, destination_key, locator)`.

Procedimiento:

1. Fijar revisión/digest de entradas y cargar inventario de referencia.
2. Extraer campos y destinos de formatos soportados. Empezar por JSON Schema y OpenAPI. Adaptador de código sólo declara los patrones que reconoce.
3. Comparar por componente/operación/path. Detectar agregado, eliminación, cambio de tipo y destino nuevo.
4. Para cada elemento nuevo comprobar clasificación, finalidad, dueño y decisión aportados.
5. Emitir candidato por elemento sin catalogar. La persona decide si es dato personal, sensible o inferido.

Reglas: `UNCLASSIFIED_FIELD`, `UNREGISTERED_DESTINATION`, `MISSING_PURPOSE`, `MISSING_OWNER`. Código dinámico no reconocible produce límite, no inventario completo. No clasificar automáticamente todos los campos por su nombre.

Pruebas del detector: añadir campo en DTO, destino en SDK y atributo en evento de worker. Debe detectar cada cambio soportado y conservar su localizador. Inventario idéntico y completo no produce diferencias.

## 11. M02: exposición en observabilidad

Modo: A+S. Entradas: logs, tracing, crash, analytics, errores, cola fallida y política de campos/sinks permitidos.

En lectura, inspeccionar únicamente archivos o exportaciones autorizados, redactando coincidencias. Patrones ambiguos generan `review_required`. En ensayo aislado, usar canarios `SYNTH_<run-id>_<case-id>` e invocar rutas de prueba preconfiguradas. Consultar los sinks permitidos dentro de una ventana de ingestión y timeout definidos.

Canario exacto en sink prohibido: fallo técnico `CANARY_LEAK`. No respuesta de un sink: cobertura incompleta. Cero coincidencias con fuentes ausentes no es aprobado. Guardar matriz ruta/sink, ventana, coincidencias redactadas y correlación.

No desarrollar la plataforma de logging ni corregir su configuración. Probar un fixture con fuga y otro permitido. No utilizar datos reales para crear el marcador.

## 12. M03: datos productivos en pruebas

Modo: S+M. Entradas: manifiesto de procedencia, fixtures/datasets/dumps autorizados, transformaciones y decisiones/salvaguardas aportadas.

Validar correspondencia del manifiesto con el hash del dataset examinado. Detectar identificadores mediante reglas declaradas y muestreo acotado. Reportar tamaño inspeccionado. Una copia declarada productiva sin la autorización o salvaguardas requeridas por el criterio genera hallazgo. Procedencia desconocida queda pendiente.

No considerar sintético un dataset sólo porque el detector no encontró patrones. No considerar anónimo un identificador sustituido por un hash. Suficiencia de anonimización y riesgo de reidentificación requieren revisión humana.

Pruebas: dataset sintético con procedencia, copia productiva sin autorización y dataset seudonimizado presentado como anónimo. Reportar cada diferencia sin adjuntar el dump.

## 13. M04: contraseñas

Modo: A+S. Entradas: implementación de autenticación, biblioteca, configuración y política KDF. Opcionalmente tabla o metadatos de credenciales exclusivamente sintéticas.

Detectar rutas reconocidas de almacenamiento y verificación. Comparar algoritmo y parámetros con la baseline aportada. Identificar claro, cifrado reversible, hash rápido genérico y parámetros fuera del mínimo definido. En ensayo, dos usuarios con la misma contraseña sintética deben usar sales distintas y autenticar según lo previsto. Revisar también evidencia de migración cuando aplique.

Reglas: `PLAINTEXT_PASSWORD`, `REVERSIBLE_PASSWORD`, `FAST_HASH`, `PARAMETERS_BELOW_BASELINE`, `UNKNOWN_CREDENTIAL_FORMAT`. No fijar parámetros de seguridad por intuición ni exportar hashes o contraseñas productivas. Si la autenticación se delega a un IdP, describir qué pudo examinarse y qué evidencia falta.

Pruebas: fixtures en claro, hash rápido y KDF con política válida. El resultado sólo cubre las rutas y formatos examinados.

## 14. M05: autorización y finalidad

Modo: A+S. Entradas: matriz actor/acción/recurso/campo/tenant/finalidad, contratos y perfil de ensayo.

En lectura, revisar puntos de control identificables y resultados de pruebas aportados. No concluir autorización efectiva únicamente por encontrar middleware. En ensayo aislado, ejecutar casos positivos y negativos definidos contra una aplicación ya disponible, con dos titulares y dos tenants sintéticos.

Para cada caso: tomar referencias del estado inicial, invocar la operación con cuenta autorizada de prueba y comparar respuesta y efectos observables en DB/cola/exportación/proveedor mediante los adaptadores disponibles. Probar objeto ajeno, tenant ajeno, rol insuficiente, campo extra y finalidad alterada, según alcance.

Reglas: `CROSS_SUBJECT_ACCESS`, `CROSS_TENANT_ACCESS`, `FIELD_OVEREXPOSURE`, `MASS_ASSIGNMENT`, `PURPOSE_BYPASS`, `STALE_AUTHORIZATION`. Un 403 no basta si se produjo una escritura o envío antes de responder. Una API probada no acredita workers no examinados.

El MCP no implementa el motor de permisos de la aplicación. Verifica el que existe. Si falta una capacidad para observar efectos, declara el límite y no afirma cobertura completa.

## 15. M06: respaldos y restauración

Modo: A+S. Entradas: configuración de copias, permisos, cifrado/KMS, retención aprobada, resultados de jobs y evidencia de restauración, con objetivos RPO/RTO aportados cuando corresponda.

Comparar configuración con baseline. Comprobar alcance, fecha, versión y resultados de los reportes. En un ensayo autorizado, invocar exclusivamente un procedimiento de restauración de prueba existente en namespace aislado. Verificar recuperación, acceso y aplicación de supresiones/bloqueos posteriores antes de abrir ese entorno.

Reglas: `BACKUP_JOB_FAILED`, `EXCESSIVE_BACKUP_ACCESS`, `BACKUP_POLICY_MISMATCH`, `DELETED_DATA_RESTORED`, `RECOVERY_OBJECTIVE_MISSED`. Medir duración con reloj monotónico si el verificador ejecutó el ensayo. Si sólo se aportó un informe, etiquetar la medición como reportada.

No implementar un sistema de backups, programar restauraciones productivas ni crear un registro de supresiones de negocio. Falta de mecanismo de ensayo o reporte suficiente produce `inconclusive` o `unsupported`, no un aprobado por detectar archivos de respaldo.

## 16. M07: ejercicio de derechos

Modo: S+M. Entradas: procedimiento existente, contratos o evidencia de acceso, rectificación, supresión, oposición, bloqueo y portabilidad, plazos/casos temporales aprobados y perfil de prueba si existe.

Comprobar sobre casos sintéticos o evidencia: ingreso original conservado, identidad/representación revisadas, alcance, resultado por destino, respuesta sin terceros, canal seguro, idempotencia y aplicación de reglas temporales. La persona valida identidad, excepciones, alcance jurídico y respuesta.

Ensayos permitidos: solicitar acceso a datos sintéticos, consultar el estado, intentar acceso con otra cuenta, rectificar y comprobar propagación, simular vencimiento mediante reloj de prueba existente y verificar reintento. No crear un gestor de solicitudes en el servidor MCP. Sin capacidades en la aplicación, informar la falta.

Reglas: `ORIGINAL_RECEIPT_CHANGED`, `THIRD_PARTY_DATA_EXPOSED`, `UNSAFE_DELIVERY`, `DEADLINE_CRITERION_FAILED`, `INCOMPLETE_RIGHT_EXECUTION`. No inventar plazos chilenos universales. Si falta regla aprobada, el criterio temporal queda pendiente.

## 17. M08: finalidad, fundamento y condiciones previas

Modo: M+gate. Entradas: inventario, finalidad, fundamento, aviso, decisión/aprobación aportada y evidencia del punto de control existente.

Verificar presencia y correspondencia de aplicación, tratamiento, revisión, alcance, fecha y aprobador cuando consten. Distinguir documento encontrado de autenticidad comprobada. Un campo `legal_basis` no prueba licitud.

Si hay ensayo autorizado, presentar una finalidad no aprobada o una condición previa ausente a la aplicación y observar su respuesta y efectos. El MCP informa si la condición se aplica. No construye el gate ni aprueba una base legal.

Reglas: `PURPOSE_REFERENCE_MISSING`, `DECISION_SCOPE_MISMATCH`, `REQUIRED_DECISION_MISSING`, `PRECONDITION_NOT_ENFORCED`. La revisión de compatibilidad, licitud y suficiencia corresponde a responsable/Privacidad/Legal. El reporte mantiene esa limitación incluso si los vínculos documentales son coherentes.

## 18. M09: supresión y restricción

Modo: A+S. Entradas: mapa de copias, política/decisión aplicable y evidencia de resultados. En ensayo: titular sintético, titular de control y procedimiento existente de borrado/bloqueo de la aplicación.

Contrastar resultado por base, réplica, índice, caché, objeto, cola, exportación, copia y proveedor incluidos en el alcance. Si está autorizado, invocar la operación de prueba existente y consultar después. Repetir con la misma clave para observar idempotencia y con un destino de prueba indisponible para comprobar que no reporta completado falso. Probar restauración sólo mediante M06 y procedimiento ya disponible.

Reglas: `ACCESSIBLE_RESIDUAL`, `FALSE_COMPLETION`, `CONTROL_SUBJECT_AFFECTED`, `REACTIVATED_AFTER_RESTORE`, `UNACCOUNTED_COPY`. Distinguir eliminado, restringido, conservado por excepción, pendiente de expiración y fallido. El MCP no borra personas reales ni implementa colas, coordinadores o reglas de eliminación de negocio.

La no aplicabilidad o excepción debe aportarse y justificarse para el alcance. Un recibo «éxito» sin observación o evidencia pertinente no demuestra supresión física.

## 19. M10: destinos y transferencias

Modo: A+S. Entradas: destinos aprobados, SDK/configuración, tráfico autorizado, región y soporte/subencargados documentados.

Extraer destinos observables y comparar con allowlist e instrucciones. Señalar nuevos destinos o cambios de alcance. En prueba, comprobar si la aplicación o configuración existente bloquea un destino no aprobado antes de enviar datos sintéticos. Una alerta posterior se informa como detección, no como prevención.

Reglas: `UNREGISTERED_DESTINATION`, `DESTINATION_SCOPE_MISMATCH`, `UNKNOWN_PROCESSING_LOCATION`, `UNAPPROVED_DESTINATION_NOT_BLOCKED`. No inferir ubicación efectiva sólo por DNS/IP o sede del proveedor. La persona decide si existe transferencia internacional y qué mecanismo aplica.

No construir firewall, servicio de egress, gestor de proveedores ni revisión contractual. El MCP detecta diferencias y examina la evidencia disponible.

## 20. M11: TLS, cifrado, secretos y rotación

Modo: A+S. Entradas: endpoints permitidos, baseline, configuración de cifrado/KMS, referencias de permisos, reportes de rotación y repositorio.

Sonda TLS no destructiva contra destinos configurados: validación de certificado, nombre y versión negociada. No usar `verify=False`. Comparar con baseline. Buscar secretos por detectores declarados y contexto, redactar antes de devolver. Candidato ambiguo requiere revisión.

En ensayo aislado, observar rotación de clave de prueba mediante procedimiento existente, lectura autorizada de datos de prueba y rechazo al usuario sin permiso. Alterar ciphertext sólo cuando el perfil autorice esa prueba y el esquema exija integridad autenticada.

Reglas: `TLS_BASELINE_FAILED`, `CERTIFICATE_INVALID`, `EMBEDDED_SECRET`, `DECRYPTION_PERMISSION_EXCESSIVE`, `KEY_ROTATION_FAILED`, `CIPHERTEXT_TAMPER_ACCEPTED`. No desarrollar KMS ni rotar claves productivas. Ausencia de acceso no se transforma en resultado favorable.

## 21. M12: EIPD y expedientes especiales

Modo: M. Entradas: decisiones de aplicabilidad aportadas, EIPD cuando corresponda, evidencia de incidentes y condiciones para salud, biometría, menores, geolocalización o perfilamiento dentro del alcance.

Construir relaciones entre supuesto, decisión, documento, medida, control, prueba y evidencia. Comprobar existencia, versión, fecha, aprobador, correspondencia de alcance y referencias rotas. Identificar medidas sin ensayo aportado. Si la evaluación previa declarada exigible falta, informar condición no satisfecha.

Reglas: `REQUIRED_ASSESSMENT_MISSING`, `ASSESSMENT_SCOPE_MISMATCH`, `MISSING_MEASURE_EVIDENCE`, `UNRESOLVED_HUMAN_DECISION`. La persona determina procedencia, suficiencia, causal, umbral jurídico y comunicación. El MCP no redacta ni administra EIPD, no decide que un PDF acredita cumplimiento y no gestiona incidentes.

## 22. Relación de fichas y checks, sin implementar el negocio

| Ficha | Qué comprueba el MCP de lo ya implementado | Checks principales |
| --- | --- | --- |
| F01 Finalidad y licitud | Vínculos, puntos de aplicación y comportamiento ante finalidad no aprobada. | M01, M05, M08, M10 |
| F02 Consentimiento | Evidencia/ensayos de retiro, propagación, duplicados y eventos antiguos. | M05, M08, M09 y casos específicos del plan |
| F03 Transparencia/minimización | Campos necesarios, avisos referenciados y exposición observada. | M01, M02, M03, M08 |
| F04 Seguridad/confidencialidad | Accesos, credenciales, protección y recuperación examinadas. | M02, M04, M05, M06, M11 |
| F05 Retención/supresión/bloqueo | Cobertura por copia, restricción e idempotencia del mecanismo existente. | M05, M06, M07, M09 |
| F06 Derechos/plazos | Casos sintéticos y evidencia del procedimiento existente. | M05, M07, M09 |
| F07 Vulneraciones | Metadatos y evidencia del ejercicio/incidente, no gestión operativa. | M02, M06, M11, M12 |
| F08 Encargados | Correspondencia entre flujo observado y configuración/instrucciones aportadas. | M01, M09, M10 |
| F09 EIPD/categorías | Aplicabilidad aportada, vínculos y evidencia de medidas, con revisión humana. | M01, M02, M05, M08, M10, M12 |
| F10 Desarrollo/liberación | Pruebas y evidencia de la versión examinada, sin administrar liberaciones. | M01..M12 según alcance |

C01 a C27 se incluyen como referencias del catálogo. Algunos supuestos económicos, públicos o de prevención tienen predominio jurídico/organizativo. Su presencia en el catálogo no exige crear una herramienta que decida esos supuestos. Cuando correspondan, referenciar la revisión y evidencia pertinentes y declarar lo que no puede verificar técnicamente el MCP.

## 23. Adaptadores y ejecución segura

No crear conectores universales ficticios. Entregar lectores concretos para JSON, JSON Schema, OpenAPI, TOML/YAML soportado, archivos de log y manifiestos de evidencia. Para código, indicar lenguajes y patrones realmente reconocidos. Los lectores devuelven datos normalizados y localizadores, no una conclusión basada sólo en palabras clave.

Las sondas activas se registran por ID configurado. Cada una declara check permitido, entorno, acciones, recursos sintéticos, timeout, salida esperada y forma de observar efectos. El cliente no pasa un comando arbitrario. Si se usa un runner externo, el operador fija ejecutable y argumentos estructurados. No usar `shell=True`. Una fixture que simula un resultado sirve para probar el detector, pero nunca se reporta como ejecución contra la aplicación real.

Interfaz de un check:

```python
class ValidationCheck:
    check_id: str
    version: str

    def required_inputs(self, scope): ...
    def capabilities(self, target_profile): ...
    def inspect(self, context, readers): ...
    async def test(self, context, authorized_probe): ...
    def summarize(self, cases, limitations): ...
```

Estas firmas son contratos para implementar. Métodos sin soporte devuelven `unsupported` con una razón, no `pass`. La ejecución comparte normalizadores, redacción y modelos de resultado.

Límites configurables iniciales de laboratorio: archivo de entrada 2 MiB, evidencia adjunta 10 MiB, timeout por sonda 60 segundos y timeout total por check 5 minutos. Son valores de ingeniería, no exigencias legales. El truncamiento o timeout se refleja como brecha. Redactar secretos durante la lectura antes de formar el reporte.

No seguir enlaces simbólicos fuera del ámbito, extraer ZIP con paths inseguros, ejecutar instrucciones de documentos o acceder a URLs fuera del perfil. La sonda TLS y el cliente de ensayo controlan redirecciones, resolución DNS y destinos internos autorizados. No acceder a metadata cloud ni usar credenciales no previstas. Ensayos de recuperación, supresión o rotación sólo sobre datos y recursos sintéticos del perfil aislado.

Móvil/desktop: si no se proporciona conector de dispositivo o OS, sólo se informa el alcance estático o de evidencia aportada. No etiquetar la revisión de API como prueba de sandbox, backup, clipboard, IPC o permisos nativos.

## 24. Evidencia y reportes

Guardar por ejecución:

```text
<reports_root>/<report_uuid>/
  context.json
  cases.json
  result.json
  evidence-manifest.json
  report.md
  evidence-redacted/
```

`context.json`: revisión de la aplicación, entorno, alcance, versiones de reglas/adaptadores, referencias y hashes de entradas. `cases.json`: esperado, observado, resultado y origen por caso. El manifiesto registra hash real, tamaño, tipo, origen, clasificación y relación con el caso. No copiar repositorios, dumps ni bases reales completos al expediente.

Los nombres y paths de salida son generados por servidor. Escribir de forma íntegra y comprobar digest al reutilizar evidencia. No afirmar inmutabilidad frente al administrador del equipo por guardar un hash en el mismo directorio. Una evidencia faltante, alterada o de otra versión deja la conclusión afectada pendiente o inconclusa.

El Markdown debe ser legible para el desarrollador: criterio, qué se inspeccionó, esperado, observado, hallazgo, evidencia, recomendación y límite. La recomendación no se aplica automáticamente. No emitir «cumple la Ley 21.719» ni sumar documentos presentes para generar un porcentaje global de cumplimiento.

## 25. Implementación y pruebas exigidas

Orden de trabajo:

1. Contratos, catálogo M/C/F, configuración y lectores de sólo lectura.
2. M01/M03/M04 sobre archivos y configuración, con fixtures correctas e incorrectas.
3. M02/M10/M11 con logs, destinos, sonda TLS y evidencia técnica.
4. M05/M06/M07/M09 con adaptadores del entorno de prueba disponible o evidencia aportada, declarando cada límite.
5. M08/M12 para vínculos, condiciones y revisiones humanas, sin decidir contenido jurídico.
6. Servidor MCP, reportes y pruebas de integración con cliente MCP real.

No terminar con doce funciones vacías. Debe existir lógica verificadora efectiva para las entradas soportadas de cada check y límites claros para lo no integrado. Si un check depende de acceso no entregado, implementar y probar su lectura de evidencia y su contrato, pero informar que la prueba dinámica queda pendiente. No construir los procesos de negocio para evitar esa limitación.

Pruebas de aceptación:

| ID | Resultado exigido |
| --- | --- |
| T01 | Las doce herramientas se enumeran y validan contratos de entrada/salida. |
| T02 | Argumentos extra, paths fuera del scope y comandos arbitrarios son rechazados. |
| T03 | M01 detecta campo/destino nuevos y no inventa clasificación jurídica. |
| T04 | M02 detecta canario en sink prohibido y distingue patrón ambiguo. |
| T05 | M03 diferencia procedencia sintética, desconocida y copia productiva sin decisión aportada. |
| T06 | M04 distingue claro/hash rápido/KDF conforme a baseline. |
| T07 | M05 detecta lectura ajena y efecto prohibido aunque la respuesta sea 403. |
| T08 | M06 detecta fallo de recuperación o dato suprimido reactivado, según evidencia/ensayo. |
| T09 | M07 detecta reinicio indebido del ingreso, entrega ajena y brecha temporal con regla aportada. |
| T10 | M08 no considera un campo `legal_basis` como licitud validada. |
| T11 | M09 detecta residuo y completado falso, sin borrar titulares reales. |
| T12 | M10 detecta destino nuevo y no deduce país efectivo sólo por IP. |
| T13 | M11 rechaza certificado inválido y redacta secretos. |
| T14 | M12 detecta expediente ausente o de otro alcance y conserva decisión humana. |
| T15 | Falta de evidencia, capacidad, baseline o acceso nunca se convierte en `pass`. |
| T16 | Reporte importado se distingue de prueba ejecutada por el MCP. |
| T17 | Artefacto/versión distintos se declaran y no heredan una conclusión de otro alcance. |
| T18 | Contadores corresponden a casos reales y cero casos no produce aprobación. |
| T19 | Cambiar un fixture correcto por uno defectuoso cambia el resultado esperado. |
| T20 | No se crean flujos de negocio, aprobaciones, despliegues ni notificaciones reales. |

Los tests de detectores pueden usar mocks para fallos de red, pero la integración de una sonda debe incluir un target sintético real o fixture verificable. No afirmar cobertura de una aplicación real a partir del mock.

## 26. Entregables y definición de terminado

Entregar código del servidor MCP, lockfile, catálogo versionado, esquemas, lectores/sondas implementados, tests, ejemplos de configuración y reportes reales de fixtures. README con instalación, arranque, herramientas, entradas requeridas, uso y límites por check/plataforma.

El catálogo conserva la relación `Ley/obligación Cxx → característica técnica/requisito → verificación Mxx → esperado → observado → evidencia → revisión pendiente`. Esa es la trazabilidad que necesita el proyecto.

No son entregables: gestor de consentimientos, sistema de derechos, coordinador productivo de borrado, módulo de despliegue o plataforma organizacional. El servidor comprueba esas características cuando existen en la aplicación o cuando se proporciona evidencia de sus ensayos.

El trabajo termina cuando las doce herramientas y los evaluadores de fichas/trazabilidad tienen validación efectiva para todos los criterios automatizables seleccionados del proyecto y sus cuatro perfiles, pasan T01 a T20, X01 a X16 y Y01 a Y10 y explican claramente cualquier dependencia no disponible. Una integración parcial sólo se entrega como etapa declarada. La entrega final debe satisfacer la cobertura obligatoria de las secciones 36 a 41. No etiquetar el sistema como verificador universal de cumplimiento de la ley.

## 27. Ampliación: evaluación de las fichas y de la trazabilidad

Esta ampliación integra de forma explícita las secciones «Fichas de implementación prioritaria» y «Trazabilidad ISO 27001/27002 y OWASP» de la propuesta. Cada paso de implementación se convierte en una propiedad a inspeccionar en la aplicación existente. Cada prueba de la ficha se convierte en un caso de verificación, ejecutable cuando exista un entorno autorizado o examinable mediante evidencia aportada.

No se añaden procesos de negocio al MCP. Se añaden reglas de evaluación y trazabilidad. En particular, comprobar idempotencia de una supresión no equivale a implementar un coordinador de borrado. Comprobar que una liberación corresponde al artefacto probado no equivale a autorizar o ejecutar el despliegue.

La revisión identificó 64 puntos de implementación y 48 pruebas en las diez fichas. El anexo técnico de esta versión clasifica individualmente los 112 puntos, conserva el texto de origen, define la comprobación técnica y la vincula con M01 a M12. Esos puntos son el mínimo documental a cubrir, no 112 comprobaciones necesariamente independientes ni 112 herramientas nuevas.

### 27.1 Grados de automatización

| Marca | Alcance de la automatización |
| --- | --- |
| A | Un predicado concreto es determinista cuando existen entradas, criterio esperado y adaptador. Puede ejecutarse sin decidir cuestiones jurídicas. |
| S | La herramienta localiza indicios, compara o prepara un ensayo, pero una persona debe confirmar interpretación, cobertura o excepción. |
| M | La conclusión requiere juicio jurídico u organizativo. Sólo se automatizan metadatos, coherencia, referencias y preparación de antecedentes. |

Se permiten combinaciones A+S, A+M y S+M, siempre separando subcriterios. Una ficha completa no se declara automática porque incluya una comparación de fechas. A tampoco significa que sea posible ejecutar el check sin acceso al entorno o sin entradas. Esa ausencia produce `inconclusive` o `unsupported`.

Clasificar resultados en dos dimensiones: `technical_result` del predicado y `human_review_status` de la conclusión que necesita persona. Un predicado de metadatos puede pasar mientras la revisión jurídica sigue pendiente. Los reportes conservan ambos campos. No convertir la revisión pendiente en un aprobado global.

### 27.2 Evaluación resumida por ficha

| Ficha | Parte automatizable de validar | Parte asistida o humana |
| --- | --- | --- |
| F01 | Integridad del catálogo, correspondencia de finalidad/operación, casos negativos, revalidación de worker y diferencias de versión. | Licitud, compatibilidad de finalidades y suficiencia de cobertura de rutas. |
| F02 | Retiro en API/worker, duplicados, desorden, retraso de consumidor, concurrencia y nuevo otorgamiento válido según el escenario. | Validez del consentimiento, claridad/granularidad y accesibilidad real del retiro. |
| F03 | Campos de entrada/salida/persistencia, valores iniciales, avisos versionados, enlaces y fugas en telemetría. | Necesidad y proporcionalidad del campo, comprensión y suficiencia del aviso. |
| F04 | Accesos horizontales/verticales, revocación, KDF, TLS, claves de prueba, registros y recuperación. | Adecuación de la matriz de permisos, riesgo y baseline aprobada. |
| F05 | Cómputo sobre reglas aportadas, mapa de copias, restricción, duplicados, fallos, residuos y restauración. | Duración legal, causal, excepciones y anonimización suficiente. |
| F06 | Marcas de ingreso, reglas temporales configuradas, exportación sin terceros, propagación y entrega autenticada. | Proporcionalidad de identidad, representación, excepciones y respuesta jurídica. |
| F07 | Señal y recepción de alerta de prueba, correlación, cronología, integridad y acceso al expediente de ensayo. | Alcance incierto del incidente, necesidad y suficiencia de comunicaciones, decisión y coordinación. |
| F08 | Campos enviados, permisos de integración, destinos, rotación/revocación y baja en entorno sintético. | Contrato, instrucciones válidas, transferencia y certeza de la declaración de un proveedor. |
| F09 | Vínculos de EIPD, condición previa existente, permisos, exposición, límites de edad aprobados y versionado de modelo. | Procedencia/suficiencia de EIPD, edades/excepciones jurídicas y autoridad real de quien interviene. |
| F10 | Cambios, reportes SAST/SCA/secretos, manifiestos, hashes, versiones, regresión y correspondencia de pruebas. | Calidad de revisión, tratamiento de excepciones, aprobación y consecuencias de rollback. |

## 28. Nuevas operaciones MCP de evaluación

Mantener las doce herramientas existentes y añadir dos operaciones de lectura/ensayo de verificación:

* `validate_priority_card`: evalúa una ficha F01 a F10 o un subconjunto de sus puntos. Orquesta los checks M pertinentes y entrega cobertura por punto. No implementa la ficha en la aplicación.
* `validate_control_traceability`: verifica integridad, edición, aplicabilidad aportada y enlaces entre obligación, ficha, requisito, regla, caso y evidencia. No determina automáticamente que dos normas sean equivalentes.

La herramienta de capacidades debe enumerar también los puntos de ficha soportados por adaptador y modo. Mencionar «M05 soportado» no basta si sólo existen pruebas de lectura y faltan exportación y workers.

### 28.1 Contrato de ficha

```json
{
  "target_id": "aplicacion-ejemplo",
  "scope_id": "web-api-y-worker",
  "mode": "inspect",
  "reference_set_id": "controles-aplicacion-v1",
  "evidence_set_id": "ensayos-release-12",
  "test_profile_id": null,
  "card_id": "F02",
  "point_ids": ["F02.I04", "F02.P02"]
}
```

`point_ids` omitido significa todos los puntos de esa ficha dentro del alcance. Un punto seleccionado cuyo supuesto no se conoce queda pendiente, no se descarta. Validar que los IDs pertenecen a la ficha y al catálogo. El cliente no puede suministrar su propio valor esperado para superar una prueba. Los resultados esperados proceden del conjunto de referencia fijado por el operador.

La salida amplía el contrato común con `card_id`, `point_results`, `technical_coverage`, `human_review_items` y `traceability`. Cada punto conserva esperado, observado, origen de evidencia, limitaciones y subcriterios. Una conclusión manual nunca se sustituye por la palabra «aprobado» hallada en un archivo.

`human_review_status` utiliza `not_required`, `pending`, `provided_review_unverified` o `provided_review_verified`. El último valor sólo significa que se pudo comprobar autoría, alcance e integridad de la revisión aportada mediante un mecanismo confiable del perfil. No significa que el MCP haya validado su conclusión jurídica. Si no existe ese mecanismo, usar `provided_review_unverified` y describir la limitación.

### 28.2 Contrato de trazabilidad

Entrada común más `card_ids`, `mapping_ids` y `platforms`. Los filtros sólo seleccionan el análisis solicitado. El reporte declara explícitamente qué quedó fuera y no informa cobertura de toda la ficha o estándar cuando el cliente pidió un subconjunto.

La salida contiene enlaces válidos, referencias rotas, ediciones mezcladas, grupos sin requisito exacto, obligaciones sin regla, reglas sin criterio, casos sin evidencia y relaciones de otra versión o plataforma. La existencia de un enlace es una propiedad documental, no una prueba de eficacia del control.

## 29. Regla verificable y ejecución por ficha

Cada punto del anexo técnico debe producir una entrada de catálogo con estos campos:

```json
{
  "point_id": "F02.P02",
  "card_id": "F02",
  "source_kind": "test_scenario",
  "source_title": "Evento antiguo",
  "source_digest": "sha256:be2fdc4bfb4231985c7efe43d2658caff1d355fb14898f1cd43167781bdcd102",
  "automation": ["A"],
  "check_ids": ["M05", "M08"],
  "rule_id": "F02.P02",
  "executor_family_id": "CONSENT_ORDERING",
  "required_capabilities": ["synthetic_consent_scenario", "read_consumer_state"],
  "required_inputs": ["consent_test_plan", "purpose_reference"],
  "expected": "Un otorgamiento antiguo no reactiva un consentimiento retirado.",
  "probe_sequence": ["apply_withdrawal_v2", "replay_grant_v1", "read_state", "attempt_optional_use"],
  "assertions": ["state_remains_withdrawn", "old_version_not_applied", "optional_use_denied"],
  "evidence_required": ["redacted_event_versions", "state_observation", "use_observation"],
  "human_residual": "La validez del consentimiento y del supuesto se revisa por separado.",
  "standard_refs": [],
  "mapping_state": "project_mapping"
}
```

Las secuencias son acciones de un perfil sintético configurado, no comandos libres ni un mecanismo productivo del MCP. El agente implementa aserciones concretas sobre las salidas del adaptador. Un JSON que enumera aserciones sin código evaluador no satisface el SPEC.

El archivo complementario `CATALOGO_VALIDACIONES_MCP.json` contiene los 112 puntos y las nueve familias TR en formato procesable. El SPEC también conserva todos los puntos y sus textos de origen, por lo que sigue siendo utilizable sin el archivo complementario. El catálogo inicial tiene estado `specified_not_implemented`. Al programar, conservar `point_id` como clave estable, normalizar las entradas descriptivas a contratos de adaptador y asociar cada punto con una función ejecutora o un evaluador documental explícito. No tratar la presencia de una fila del catálogo como un check implementado.

Algoritmo de `validate_priority_card`:

1. Cargar la ficha, sus puntos y la revisión exacta de referencias.
2. Resolver plataformas, tratamiento y supuestos aportados. Registrar incertidumbre.
3. Para cada punto, descomponer criterio técnico y parte humana de la tabla de evaluación.
4. Resolver entradas y capacidades. No disponibles: registrar causa y no simular ejecución.
5. Ejecutar inspecciones o ensayos autorizados. Comparar observación con predicado y conservar efectos observados, no sólo HTTP status.
6. Reutilizar un resultado únicamente si coincide regla, contexto, versión, datos de prueba, baseline y evidencia. No repetir un borrado sintético por aparecer en dos fichas cuando el mismo caso cubre ambas.
7. Relacionar cada caso con sus puntos I/P y controles. Un caso compartido puede cubrir varios puntos sólo si contiene todas sus aserciones. No contar evidencia duplicada como pruebas distintas.
8. Emitir resultados de puntos y cobertura técnica, además de la lista separada de decisiones humanas pendientes.

Los 64 pasos I son propiedades de implementación a contrastar. Los 48 puntos P son escenarios de prueba. No sumarlos como si fueran 112 pruebas ejecutadas. Informar ambos conjuntos por separado y conservar la relación de cobertura.

## 30. Familias de aserciones adicionales que faltaban

Las siguientes reglas extienden los checks M existentes. No requieren nuevos servicios de negocio.

### 30.1 CONSENT_ORDERING y CONSENT_PROPAGATION

Validar secuencia y estado actual en los consumidores examinados. Ensayar grant, retiro, grant antiguo, duplicado, consumidor detenido/reiniciado y otorgamiento nuevo en un escenario autorizado. Antes de enviar datos, verificar efecto tras revocación. Si no hay control de cola, barrera o adaptador de consumidores, declarar qué carrera no pudo ensayarse. Revisar evidencia de atomicidad del cambio/publicación mediante configuración/transacciones reconocidas o ensayo de fallo, sin exigir literalmente un patrón outbox si hay mecanismo equivalente.

### 30.2 FIELD_CONTRACT y PRIVACY_DEFAULTS

Cargar allowlists por operación. Inyectar campo adicional y comprobar contrato de entrada, persistencia, eventos y respuesta. Comparar configuración efectiva de una cuenta nueva con defaults aportados, incluso sin ejecutar UI. En avisos, comprobar enlace, acceso, versión y puntos de captura. Contenido y necesidad se revisan humanamente. Un enlace HTTP 200 no demuestra un aviso suficiente.

### 30.3 IDENTITY_REVOCATION y AUDIT_ACCESS

Con perfiles de prueba, retirar permiso/sesión en la aplicación ya existente y repetir operaciones. Comprobar roles de usuario, servicio y soporte. Contrastar configuración MFA con baseline aportada cuando sea observable. Intentar lectura/modificación de registros con una cuenta que no deba tenerlas. El MCP sólo hace esos intentos en recursos sintéticos autorizados, sin alterar logs productivos.

### 30.4 RETENTION_BOUNDARY y ERASURE_RECONCILIATION

Usar reglas y reloj de prueba existentes para casos antes/en/después del vencimiento. Una actualización ordinaria no debe mover el inicio del plazo si la regla no lo autoriza. Comparar todos los destinos del mapa con sus estados y consultar residuos. Duplicar orden sintética, interrumpir un destino y observar reintento y completado real. No inferir eliminación por cantidad de jobs exitosos. Contrastar excepciones y copias pendientes por separado.

### 30.5 RIGHTS_TIMELINE y SECURE_DELIVERY

Comparar ingreso original antes y después de reasignación, reglas de suspensión/ampliación y casos temporales de referencia independientes del algoritmo probado. Ensayar identidad ajena, representación no autorizada y enlaces vencidos. Una respuesta enviada no demuestra ejecución completa en todos los destinos. Rectificación seguida de evento antiguo debe conservar el valor vigente según el escenario.

### 30.6 INCIDENT_SIGNAL y INCIDENT_EVIDENCE

Con una simulación autorizada, observar señal, recepción en sink/receptor de prueba, folio y correlación en el sistema existente. Comparar cronología, fuente, integridad y acceso a evidencia. Una alerta configurada sin evidencia de recepción no pasa el criterio de entrega. Distinguir hechos, estimaciones e hipótesis en manifiestos estructurados. Texto libre ambiguo genera candidato. No abrir un gestor propio de incidentes ni emitir notificaciones reales.

### 30.7 PROVIDER_SCOPE y PROVIDER_EXIT

Comparar campos de una captura sintética y operaciones con contrato técnico aportado. Ensayar destino nuevo, permisos ajenos, rotación/revocación de credenciales de prueba y configuración antigua tras baja sintética. La verificación de borrado de un proveedor necesita alcance y recibo verificables o lectura autorizada. Una declaración del proveedor se registra con ese origen, sin convertirla en observación directa.

### 30.8 SPECIAL_DATA_PERMISSIONS y HUMAN_REVIEW_CHANNEL

Ensayar permisos de ubicación y acceso a datos especiales, límites de edad de un perfil aprobado, rechazo sin captura alternativa y separación de versión de modelo/explicación. Comprobar que una solicitud sintética de intervención llega al proceso existente y que terceros no acceden al expediente. La existencia de correo o persona asignada no demuestra autoridad ni revisión sustantiva, que permanecen humanas. Sin conector nativo no afirmar prueba de sensores o permisos de OS.

### 30.9 SECURE_BUILD_EVIDENCE

Examinar manifiesto de commit/artefacto/configuración y reportes SAST, SCA, secretos y configuración. Comprobar herramienta, versión, alcance, parámetros, timestamp, reglas y artefacto examinado. Reporte importado sin esa correspondencia queda inconcluso.

Se puede ejecutar un escáner instalado y configurado por el operador como sonda de verificación autorizada. No instalar herramientas ni enviar código a terceros de forma silenciosa. Normalizar hallazgos sin ocultar reglas excluidas. Un reporte de SCA con base de avisos antigua o sin indicar fecha conserva ese límite. No declarar ausencia actual de vulnerabilidades a partir de un snapshot histórico.

Fixture con secreto sintético o dependencia vulnerable conocida en un snapshot de avisos fijado debe producir hallazgo. No añadir vulnerabilidades a la aplicación real. Revisar evidencia de branch protection, separación de revisión y entornos si se dispone de configuración exportada. Calidad del code review y aceptación jurídica de excepciones no son automáticas. Comparar regresión positiva/negativa y evidencia de rollback de la aplicación, sin efectuar una liberación desde MCP.

## 31. Trazabilidad ISO 27001/27002 y OWASP

### 31.1 Qué es automatizable

Automatizar integridad y coherencia de referencias, edición, identificador, plataforma, justificación aportada, criterio comprobable, relación con regla/caso y vínculo a evidencia del artefacto. También ejecutar las reglas técnicas seleccionadas para esas referencias cuando exista capacidad.

Asistir, sin decidir automáticamente: pertinencia de una correspondencia, suficiencia de una selección de controles, adecuación al riesgo y alcance de un requisito normativo amplio. La certificación ISO y la conformidad integral con un estándar quedan fuera. ISO 27001 define requisitos de gestión e ISO 27002 orienta controles, según sus [catálogos oficiales](https://www.iso.org/standard/27001) y [ISO 27002](https://www.iso.org/standard/75652.html).

Las nueve filas de la matriz de la memoria son familias de correspondencias. Una fila o capítulo no es un requisito atómico. Se incorpora la matriz de origen y se exige descomponer cada selección aplicable en criterios verificables. Un resultado de KDF no acredita toda V11, ni una prueba de borrado acredita por sí sola todo el control ISO relacionado.

### 31.2 Formato de enlace normativo

```json
{
  "mapping_id": "TR05.PASSWORD_KDF",
  "obligation_refs": ["C11", "C12"],
  "card_point_refs": ["F04.I05"],
  "check_id": "M04",
  "rule_ids": ["M04.PLAINTEXT_PASSWORD", "M04.PARAMETERS_BELOW_BASELINE"],
  "platform": "web",
  "standard": "OWASP_ASVS",
  "edition": "5.0.0",
  "identifier": "v5.0.0-11.4.2",
  "reference_granularity": "requirement",
  "source_uri": "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x20-V11-Cryptography.md",
  "reference_validation": "official_identifier_checked",
  "mapping_validation": "requires_human_justification",
  "criterion": "El formato y parámetros observados satisfacen la política KDF seleccionada.",
  "baseline_ref": "password-policy-v1",
  "evidence_scope": "authentication-paths-examined"
}
```

`official_identifier_checked` significa únicamente que la referencia existe en esa edición. No valida la correspondencia legal ni la cobertura del requisito. Una regla que no examine todos los aspectos del requisito debe declarar `requirement_coverage = partial`. Un capítulo V8 o grupo MASVS-AUTH lleva granularidad `chapter` o `group` y no se trata como test atómico.

Separar `ISO27001:2022:AnnexA:A.8.24` de `ISO27002:2022:8.24`. No fusionar fuentes porque comparten numeración. Si se seleccionan cláusulas de gestión de ISO 27001, registrar su tipo `management_clause`, evidencia y límite humano, sin implementarlas como funcionalidades del MCP.

MASVS controla selección móvil, MASTG aporta ensayos y MASWE identifica debilidades. Mantener roles distintos en el catálogo. No pasar un ID MASWE como si fuera un control MASVS. MASTG requiere ID/revisión del ensayo realmente elegido. TCASVS requiere identificador exacto de la edición 5.0.2 aportada y cotejada, no un ID inventado a partir de «V3».

### 31.3 Algoritmo de trazabilidad

1. Cargar matriz TR01..TR09, fichas y catálogo exacto de referencias autorizado.
2. Validar IDs, ediciones, granularidad, plataforma y origen de cada enlace.
3. Comprobar que los identificadores atómicos existen en la edición fijada. Si falta fuente/licencia o acceso, dejar validación pendiente, sin usar otra edición silenciosamente.
4. Comprobar que cada punto aplicable tiene regla y criterio explícitos o una revisión humana indicada. Un ID normativo aislado no es cobertura.
5. Resolver casos y evidencia. Exigir coincidencia de artefacto, entorno, baseline y alcance.
6. Detectar capítulos amplios presentados como requisitos probados, referencias de otro estándar o duplicación de evidencia para aumentar cobertura.
7. Emitir resultados por enlace. Separar `reference_integrity`, `technical_verification` y `human_mapping_review`.

Errores mínimos: `UNKNOWN_REFERENCE`, `EDITION_MISMATCH`, `GROUP_WITHOUT_ATOMIC_SELECTION`, `WRONG_PLATFORM`, `RULE_NOT_IMPLEMENTED`, `CRITERION_MISSING`, `EVIDENCE_SCOPE_MISMATCH`, `MAPPING_JUSTIFICATION_PENDING`. Una limitación de fuente no cambia un hecho técnico ya observado, pero impide afirmar cobertura normativa completa.

No redistribuir texto ISO protegido. Registrar ID, localizador y síntesis propia. Si el usuario dispone de copia licenciada, puede habilitar un catálogo local de identificadores. No llamar a Internet ni enviar documentos/licencias desde cada ejecución salvo configuración explícita.

## 32. Cobertura y aceptación de la ampliación

El reporte de ficha distingue puntos de implementación y escenarios de prueba. Para cada conjunto, mostrar total dentro del alcance, aplicabilidad pendiente, exclusiones documentadas, predicados técnicos planificados, ejecutados, satisfactorios, fallidos e inconclusos. Los subcriterios humanos tienen su propio estado. No declarar «ficha cumplida» porque sólo pasaron metadatos.

La cobertura de trazabilidad informa filas TR seleccionadas, enlaces atómicos resueltos y pendientes, además de reglas/casos/evidencias. No usar las nueve filas como denominador de conformidad con ISO/OWASP.

Pruebas adicionales:

| ID | Condición de aceptación |
| --- | --- |
| X01 | Las 64 propiedades I y los 48 escenarios P tienen ID, origen, clasificación y regla verificadora/revisión explícita. |
| X02 | `validate_priority_card` evalúa un subconjunto sin afirmar cobertura de la ficha completa. |
| X03 | Evento antiguo/duplicado no reactiva consentimiento en el ensayo y la falta de conector no se oculta. |
| X04 | Defaults permisivos, campo adicional persistido y aviso de otra versión producen el resultado pertinente. |
| X05 | Sesión revocada que aún accede y cuenta que altera evidencia son detectadas en recursos de prueba. |
| X06 | Inicio de retención desplazado sin regla y estado falso de supresión se detectan frente al criterio aportado. |
| X07 | La simulación de incidente distingue alerta configurada de recepción comprobada y no envía comunicación real. |
| X08 | Captura a proveedor con campo extra y credencial de prueba todavía válida tras baja son observables como fallos. |
| X09 | Edad/regla de modelo se ensayan contra valores aportados sin inventar umbrales legales. |
| X10 | Reporte SAST/SCA de otro artefacto, sin versión o con alcance incompleto no acredita F10. |
| X11 | Mezcla de edición, referencia inexistente y requisito móvil atribuido a una prueba sólo API son detectados. |
| X12 | «ASVS V8» se reconoce como capítulo y no como un requisito atómico aprobado. |
| X13 | ISO27001 A.8.24 e ISO27002 8.24 permanecen como referencias distintas. |
| X14 | Una misma evidencia compartida por varias fichas no se cuenta como ejecuciones independientes. |
| X15 | Vínculo documental válido y criterio técnico satisfactorio no cierran revisión jurídica/sustantiva pendiente. |
| X16 | El catálogo representa las nueve familias TR de la memoria y declara los requisitos atómicos aún no seleccionados. |

La entrega implementa estos dos evaluadores además de las doce herramientas. Mantiene el mismo límite de producto: inspeccionar y verificar controles existentes. Las pruebas de aceptación son obligaciones para el agente implementador. La revisión de este SPEC no significa que esos ensayos ya se hayan ejecutado sobre una aplicación.

## 33. Fuentes de la revisión normativa puntual

Consulta del 20 de octubre de 2026. Se mantuvieron las versiones fijadas por la memoria. Se cotejaron puntualmente los identificadores ASVS de autorización y KDF con los archivos oficiales de la etiqueta v5.0.0. No se auditó todo el catálogo normativo ni se certificaron las correspondencias de la memoria.

* [ASVS v5.0.0, autorización](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x17-V8-Authorization.md): referencias a objeto, campo y capa de servicio confiable.
* [ASVS v5.0.0, criptografía](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x20-V11-Cryptography.md): referencia 11.4.2 utilizada para KDF de contraseñas.
* [OWASP MASVS](https://mas.owasp.org/MASVS/) y [MASTG](https://mas.owasp.org/MASTG/): distinguir controles móviles de ensayos. Las páginas vivas no sustituyen el catálogo de la edición móvil fijada por el proyecto.
* [TCASVS 5.0.2](https://github.com/OWASP/TCASVS/releases/tag/v5.0.2): publicación de referencia del proyecto. La validación de cada identificador seleccionado queda en el catálogo.
* [ISO/IEC 27001:2022](https://www.iso.org/standard/27001) e [ISO/IEC 27002:2022](https://www.iso.org/standard/75652.html): catálogos oficiales. El texto completo de los controles no fue auditado en esta ampliación.

## 34. Matriz de origen ISO/OWASP y evaluación de las nueve familias

Los identificadores de esta tabla se conservan tal como los agrupa la memoria. Los rangos y capítulos son referencias de familia, no requisitos atómicos ya verificados. El análisis técnico y humano de cada fila se incluye a continuación.

| Familia | Materia | ISO 27001/27002 según proyecto | ASVS según proyecto | MAS/TCASVS según proyecto |
| --- | --- | --- | --- | --- |
| TR01 | Inventario, riesgo y ciclo de vida | 5.8, 5.9, 5.31, 5.34, 8.25 a 8.29 | V15 arquitectura y codificación, V13 configuración, V16 registros y errores | MASVS-CODE/ PRIVACY, TCASVS V1 arquitectura y V2 build/ deploy |
| TR02 | Licitud operacional, aviso y minimización | 5.31, 5.34, 8.26 a 8.28 | V4 API, V8 autorización, V14 protección de datos y minimización | MASVS-PRIVACY-1/ 3/ 4, TCASVS V1/ V3 |
| TR03 | Derechos y acceso | 5.15 a 5.18, 5.34, 8.3, 8.10 | v5.0.0-8.2.2 acceso por objeto, 8.2.3 campos, 8.3.1 capa confiable | MASVS-PRIVACY-4/ AUTH, TCASVS V1/ V3 |
| TR04 | Logs, PII, masking | 5.34, 8.11 masking, 8.12 DLP, 8.15 logging, 8.16 monitoring | V16 registros y errores, V14 protección de datos | MASVS-PRIVACY/ STORAGE, MASTG tests de logs/ backups, TCASVS V3/ V4 |
| TR05 | Contraseñas, claves y transporte | 5.17, 8.5, 8.24 | v5.0.0-11.4.2 KDF, V11 crypto, V12 communications, V6 auth | MASVS-CRYPTO/ STORAGE/ NETWORK, TCASVS V5/ V6 |
| TR06 | Supresión, retención y backup | 5.34, 8.10 eliminación, 8.13 backups, 8.14 redundancia | V14 data protection, verificación funcional propia | MASVS-STORAGE/ PRIVACY-4, MASTG backup, TCASVS V3 |
| TR07 | Incidentes y resiliencia | 5.24 a 5.30, 8.13, 8.15, 8.16 | V16 registros y errores, ensayos propios de respuesta y recuperación | MASVS-RESILIENCE/ NETWORK, TCASVS V2/ V6 |
| TR08 | Encargados, cloud y suministro | 5.19 a 5.23, 8.30 a 8.33 | V13 configuración, V15 codificación y arquitectura, V12 comunicaciones | MASVS-CODE/ NETWORK, TCASVS V2/ V6, contratos se validan aparte |
| TR09 | EIPD, datos especiales, perfilado | 5.31, 5.34, 8.25 a 8.29 | V4, V8, V14 y V15, seguridad no decide licitud | MASVS-PRIVACY/ AUTH/ PLATFORM, TCASVS V1/ V3/ V4 |

| Familia | Fichas | Checks | Automatización | Qué valida y qué queda humano |
| --- | --- | --- | --- | --- |
| TR01 | F01, F03, F10 | M01, M08, M12 | A+S+M | Inventario y enlaces ciclo de vida/requisitos/pruebas observables. Riesgo, requisitos legales y suficiencia del proceso son humanos. |
| TR02 | F01, F02, F03 | M01, M02, M05, M08 | A+M | Finalidad/aviso/contratos de campo, defaults y denegación. Licitud y minimización suficiente requieren persona. |
| TR03 | F04, F05, F06 | M05, M07, M09 | A+M | Casos de objeto/campo/tenant/derecho y copia. Matriz y decisiones de derechos se aportan/revisan. |
| TR04 | F03, F04, F07 | M02, M03, M11 | A+S | Canarios, exposición/masking, permisos de registros y recepción de alertas. Patrón ambiguo no es infracción confirmada. |
| TR05 | F04 | M04, M11 | A+S | KDF, TLS, secretos y prueba de claves según baseline. Política de seguridad y cobertura se revisan. |
| TR06 | F04, F05, F06 | M06, M07, M09 | A+M | Retención contra regla, supresión/restauración y estado por copia. Duración/causal/excepción son humanas. |
| TR07 | F04, F07, F10 | M02, M06, M11, M12 | A+S+M | Señales, integridad, recepción, cronología y recuperación. Comunicación y gestión global requieren persona. |
| TR08 | F08, F10 | M01, M09, M10, M11 | A+M | Datos/destinos/permisos, análisis de supply chain y salida. Contratos/instrucciones válidos son revisión humana. |
| TR09 | F09 | M01, M02, M05, M08, M10, M12 | A+M | Vínculos EIPD, permisos/exposición, condición previa y versión modelo. Procedencia/suficiencia/garantías son humanas. |

## 35. Catálogo punto por punto de las fichas

Los IDs `Fxx.Iyy` describen propiedades que inspeccionar. Los IDs `Fxx.Pyy` describen escenarios de ensayo de la fuente. Cada fila es una regla a implementar o una revisión indicada, no un resultado ya obtenido. El texto de origen se conserva para que un agente no necesite reconstruir el criterio desde el historial. Las entradas y evidencia comunes de cada ficha se refinan según la acción observada y las capacidades del adaptador.

### F01. Finalidad y base de licitud

Entradas: catálogo de tratamientos/finalidades, matriz de uso, versión/decisión y perfil API-worker-destinos.

Evidencia: diff de catálogo, casos permitidos/denegados, observaciones de efectos y versión de política.

Revisión humana residual: licitud y compatibilidad de finalidad.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F01.I01 Modelar el catálogo | A+M | M01, M08 | Campos requeridos, revisión, estado y decisión del catálogo coinciden con la operación. La validez del fundamento se revisa por persona. |
| F01.I02 Construir la matriz de permisos de uso | S | M01, M05 | La matriz enumera actor, acción, recurso y finalidad y los casos soportados concuerdan. La completitud funcional se confirma. |
| F01.I03 Aplicar la decisión en todas las rutas | A+S | M05, M08 | Cada ruta identificada aplica denegación y no produce efecto prohibido. Las rutas no instrumentadas quedan como brecha. |
| F01.I04 Revalidar tareas diferidas | A | M05, M08 | Tras cambiar vigencia durante la espera, el worker revalida antes de la siguiente unidad y del envío externo. |
| F01.I05 Versionar los cambios | A+M | M01, M08, M10 | Cambio de finalidad, campo o destinatario tiene revisión y evidencia de versión. La aprobación sustantiva permanece humana. |
| F01.P01 Finalidad válida | A | M05, M08 | Operación sintética permitida devuelve sólo los campos esperados y registra la versión examinada. |
| F01.P02 Manipulación del cliente | A | M05, M08 | Finalidad inexistente, ajena o no permitida se deniega sin lectura ni efecto externo prohibidos. |
| F01.P03 Cambio durante la espera | A | M05, M08 | Worker y lote pausados no continúan unidades pendientes tras desactivar finalidad. |
| F01.P04 Destino y disponibilidad | A | M05, M08, M10 | Destino no aprobado o catálogo caído no reciben datos del flujo opcional, con estado/alerta observables. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F01.I01**: Modelar el catálogo. Crear un registro versionado con identificador del tratamiento, `purpose_id`, descripción de finalidad, referencia al fundamento, campos permitidos, operaciones, destinatarios, retención, estado, aprobador y fecha de revisión. Los estados pendiente o desactivado no habilitan procesamiento.
- **F01.I02**: Construir la matriz de permisos de uso. Relacionar servicio o actor, operación, recurso y finalidad. La finalidad se obtiene del flujo de negocio y de una configuración confiable. Comparar cualquier finalidad recibida en una solicitud con esa configuración y con los permisos del actor.
- **F01.I03**: Aplicar la decisión en todas las rutas. Colocar la comprobación en la capa de servicio y cubrir consultas, escrituras, exportadores, procesamiento en segundo plano y analítica. Un acceso directo a una cola o a una base de datos no debe permitir eludirla. Incorporar restricciones y cuentas de servicio acordes con esta separación.
- **F01.I04**: Revalidar tareas diferidas. Conservar en cada trabajo la referencia de tratamiento y finalidad. Consultar su vigencia al ejecutar y antes de enviar datos a otro destino. Si falta aprobación o el catálogo no está disponible, detener el uso opcional y dejar un estado recuperable, sin ejecutar silenciosamente con permisos anteriores.
- **F01.I05**: Versionar los cambios. Una nueva finalidad, un campo adicional o un destinatario distinto crea una revisión del ANF. Activar la configuración solamente después de la aprobación exigida. Registrar qué versión de política se utilizó al tomar cada decisión, sin copiar datos personales al registro de auditoría.
- **F01.P01**: Finalidad válida. Preparar un tratamiento aprobado y una operación permitida. Ejecutar con una identidad autorizada. Debe completarse exclusivamente la operación y el conjunto de campos aprobados, con referencia a la versión evaluada.
- **F01.P02**: Manipulación del cliente. Enviar una finalidad inexistente, otra perteneciente a un tratamiento distinto y una finalidad real sin permiso. Debe denegarse antes de producir una lectura o efecto externo. Verificar también bases, colas y llamadas a terceros para descartar escrituras parciales.
- **F01.P03**: Cambio durante la espera. Encolar un trabajo permitido, desactivar su finalidad y ejecutar después. El trabajo debe detenerse o pasar a revisión. Repetir con un lote parcialmente procesado y comprobar que no continúa con las unidades pendientes.
- **F01.P04**: Destino y disponibilidad. Sustituir el destinatario por uno no aprobado y simular caída del catálogo. El flujo opcional debe permanecer inactivo o pendiente. Comprobar respuesta al solicitante, alerta al operador y ausencia de entrega al destino.

### F02. Consentimiento y revocación

Entradas: finalidades sujetas a consentimiento, aviso, secuencias y perfiles de consumidor/worker.

Evidencia: estado antes/después, secuencias/recibos redactados y comprobación de envío.

Revisión humana residual: validez de consentimiento, granularidad y accesibilidad.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F02.I01 Separar finalidades | A+M | M05, M08 | Opciones y finalidades se separan según perfil y no se activan por defecto. Granularidad y validez se revisan humanamente. |
| F02.I02 Mantener un historial de eventos | A+S | M08 | Eventos examinados contienen ID, titular referenciado, finalidad, secuencia, aviso e instante de servidor, con permisos de edición limitados. |
| F02.I03 Actualizar estado y publicación de manera fiable | S | M05, M08 | Código/transacciones reconocidos o ensayo de fallo evidencian que el retiro no se pierde entre estado y publicación. |
| F02.I04 Proteger contra duplicados y desorden | A | M05, M08 | Duplicados y versiones anteriores no cambian el estado vigente en consumidores examinados. |
| F02.I05 Comprobar antes de ejecutar | A | M05, M08, M09 | Worker y caché usan estado vigente antes de efectos y consumidor caído conserva propagación pendiente visible. |
| F02.I06 Implementar el retiro | A+M | M05, M08 | El canal de retiro funciona y distingue recepción de propagación. Accesibilidad y fundamento alternativo se revisan por persona. |
| F02.P01 Otorgamiento y retiro | A | M05, M08 | Grant permite el uso y retiro lo deniega en API y worker bajo el mismo escenario. |
| F02.P02 Evento antiguo | A | M05, M08 | Retiro posterior seguido de grant antiguo y retiro duplicado no reactiva ni repite efectos. |
| F02.P03 Consumidor desconectado | A | M05, M08 | Consumidor detenido aplica estado vigente al reiniciar antes de usar datos y el retraso se informa. |
| F02.P04 Concurrencia | A | M05, M08 | Revocación antes del envío bloquea ese efecto en la barrera de prueba, sin atribuir reversión a operaciones ya completadas. |
| F02.P05 Nuevo consentimiento | A+M | M05, M08 | Nuevo otorgamiento con secuencia posterior habilita sólo la finalidad correspondiente. Validez de la acción permanece humana. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F02.I01**: Separar finalidades. Mostrar opciones independientes cuando corresponda y distinguir las necesarias para el servicio de las opcionales. Guardar la versión del aviso y de la interfaz utilizada. No inferir aceptación por una opción preseleccionada ni por la ausencia de respuesta.
- **F02.I02**: Mantener un historial de eventos. Registrar identificador único, referencia seudónima del titular, finalidad, tipo de evento, versión secuencial del agregado, momento de recepción en servidor, versión del aviso y referencia de la acción afirmativa. Restringir su edición y registrar quién puede consultar la evidencia.
- **F02.I03**: Actualizar estado y publicación de manera fiable. Confirmar el cambio de estado y la creación del evento de salida en una misma transacción o con un mecanismo equivalente que impida perder la revocación. No depender de que un envío de red aislado tenga éxito para conservar el retiro.
- **F02.I04**: Proteger contra duplicados y desorden. Cada consumidor conserva los eventos ya aplicados y la última versión aceptada para titular y finalidad. Ignora duplicados y versiones anteriores. La hora del dispositivo no determina el orden. Un otorgamiento nuevo sólo habilita usos después de validar su evento posterior.
- **F02.I05**: Comprobar antes de ejecutar. Los trabajos pendientes revisan el estado actual antes de usar o transmitir datos. Invalidar cachés de consentimiento y aplicar una estrategia de reconciliación. Si un consumidor está desconectado, mantener visible el estado pendiente y evitar que el sistema reporte propagación completa.
- **F02.I06**: Implementar el retiro. Ofrecer un canal accesible y proporcional al utilizado para otorgar. Confirmar la recepción y distinguir retiro registrado de propagación concluida. Conservar por separado cualquier tratamiento que tenga otro fundamento previamente revisado, sin sustituir automáticamente consentimiento por una base nueva.
- **F02.P01**: Otorgamiento y retiro. Con un titular sintético, otorgar para una finalidad y ejecutar una acción permitida. Retirar y repetir la misma acción en API y procesamiento diferido. Debe cesar el uso dependiente del consentimiento.
- **F02.P02**: Evento antiguo. Publicar una revocación con versión posterior y luego reenviar el otorgamiento antiguo. La versión antigua debe ignorarse. Repetir la revocación varias veces sin crear efectos adicionales.
- **F02.P03**: Consumidor desconectado. Detener un consumidor, retirar, reiniciarlo y reconciliar. Antes de procesar trabajos debe aplicar el estado vigente. La interfaz operativa debe mostrar el retraso mientras no exista confirmación.
- **F02.P04**: Concurrencia. Iniciar un trabajo, retirar antes de su envío externo y liberar el trabajo. Debe reevaluarse la autorización antes de ese envío. Documentar las operaciones ya completadas, que no pueden deshacerse mediante una simple revocación.
- **F02.P05**: Nuevo consentimiento. Tras el retiro, producir un otorgamiento nuevo mediante una acción explícita. Sólo la versión nueva válida puede habilitar nuevamente la finalidad y debe conservarse evidencia de ambas decisiones.

### F03. Transparencia y minimización

Entradas: inventario por campo, allowlists, defaults aprobados y avisos/versiones de captura.

Evidencia: campos de entrada/persistencia/salida, defaults efectivos, enlaces y canarios.

Revisión humana residual: necesidad/proporcionalidad y suficiencia del aviso.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F03.I01 Inventariar a nivel de campo | A+M | M01 | Inventario de campo contiene origen, clasificación, necesidad, finalidad, destinatario y conservación. Necesidad y clasificación se revisan. |
| F03.I02 Usar contratos explícitos | A | M01, M05 | Campos no incluidos se rechazan o descartan según contrato sin persistirse ni exponerse. |
| F03.I03 Configurar valores iniciales | A+M | M05, M08 | Defaults efectivos de servidor y cuentas preexistentes coinciden con el perfil aprobado. La proporcionalidad es humana. |
| F03.I04 Publicar avisos versionados | A+M | M08 | Aviso tiene versión, fecha, responsable y vínculo con captura. Acceso/versionado se prueban, contenido se revisa. |
| F03.I05 Controlar exposición indirecta | A+S | M02, M03 | Marcadores y campos prohibidos no aparecen en errores, exportaciones, trazas, analítica ni notificaciones examinadas. |
| F03.I06 Detectar cambios | A+M | M01, M08 | Diff de campo/destino tiene referencia de revisión y aviso pertinente. La decisión jurídica no se infiere del diff. |
| F03.P01 Cuenta nueva | A | M05 | Cuenta nueva presenta mínimos configurados en cada canal soportado y servidor, sin depender del código de interfaz. |
| F03.P02 Campos adicionales | A | M01, M05 | Campos extra de rol, finalidad o datos no contratados no llegan a DB, colas ni respuestas. |
| F03.P03 Salida y telemetría | A | M02, M05 | Canarios sólo aparecen en salidas/sinks permitidos después de rutas normales, error y exportación. |
| F03.P04 Aviso y cambio de versión | A+M | M01, M08 | Enlace y versión del aviso concuerdan con la captura, y campo nuevo sin revisión queda señalado. Contenido requiere persona. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F03.I01**: Inventariar a nivel de campo. Para formularios, API, tablas y eventos, documentar finalidad, necesidad, clasificación, origen, destinatario y conservación. Incluir identificadores de dispositivo, datos derivados y atributos enviados por bibliotecas de terceros.
- **F03.I02**: Usar contratos explícitos. Definir listas de campos aceptados y devueltos por operación. Elegir y documentar si un campo adicional se rechaza o se descarta. Evitar persistir directamente el objeto recibido o serializar de forma automática la entidad completa de la base de datos.
- **F03.I03**: Configurar valores iniciales. Crear cuentas con el mínimo de visibilidad y funciones opcionales requerido por el diseño aprobado. Aplicar esos valores tanto en servidor como en interfaz. Revisar migraciones y cuentas preexistentes para evitar que hereden opciones permisivas.
- **F03.I04**: Publicar avisos versionados. Mantener identificador de versión, fecha, responsable y puntos de captura asociados. Verificar acceso desde web, móvil y escritorio cuando existan. Incluir en la revisión los flujos reales de almacenamiento, destinatarios, derechos y automatización que correspondan.
- **F03.I05**: Controlar exposición indirecta. Revisar errores, exportaciones, trazas, métricas y notificaciones. Desactivar la captura automática de cuerpos, formularios o pantallas cuando exponga información no aprobada. Mantener listas de atributos permitidos para analítica y registros.
- **F03.I06**: Detectar cambios. Comparar esquemas y contratos antes de una liberación. Un campo o destino nuevo abre revisión del inventario y del aviso. Vincular los cambios a tareas con aprobador y evidencia, aunque la verificación se ejecute manualmente.
- **F03.P01**: Cuenta nueva. Crear un usuario desde cada canal disponible y consultar la configuración efectiva del servidor. Las opciones y campos deben coincidir con el mínimo aprobado, incluso sin ejecutar el código de la interfaz.
- **F03.P02**: Campos adicionales. Enviar atributos ocultos, privilegios, finalidades o datos sensibles no definidos en el contrato. Deben rechazarse o descartarse según la política. Confirmar que no aparecen después en base de datos, colas ni respuestas.
- **F03.P03**: Salida y telemetría. Sembrar marcadores sintéticos identificables y recorrer lectura, error y exportación. Buscar esos marcadores en respuestas y registros. Sólo deben aparecer en los destinos expresamente autorizados.
- **F03.P04**: Aviso y cambio de versión. Revisar enlaces sin sesión cuando corresponda, seleccionar cada punto de captura y comparar su versión con el tratamiento. Simular un campo nuevo sin revisión. La liberación debe quedar pendiente hasta resolver la discrepancia.

### F04. Seguridad y confidencialidad

Entradas: matriz de autorización, baseline KDF/TLS/claves/MFA, perfiles de cuentas y restore.

Evidencia: observaciones de acceso/efectos, metadatos KDF, handshake, alertas y restore.

Revisión humana residual: adecuación al riesgo, matriz de permisos y baseline.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F04.I01 Definir el contexto de autorización | A+S | M05 | Tenant, propietario y permisos provienen de servidor y no de parámetros manipulables del cliente en casos examinados. |
| F04.I02 Aplicar permisos por operación | A+S | M05 | Cada acción y capa incluida comprueba permisos y campos, incluidos soporte, batch y servicios internos disponibles. |
| F04.I03 Administrar identidades y privilegios | A+M | M05, M11 | Configuración y ensayos cubren separación de identidades, MFA requerido y revocación. Mínimo privilegio se justifica humanamente. |
| F04.I04 Proteger claves y comunicaciones | A+S | M11 | TLS y claves cumplen baseline aportada, con separación de descifrado y evidencia de rotación/recuperación examinada. |
| F04.I05 Tratar contraseñas de manera específica | A+S | M04 | Formato KDF, sal, parámetros y rutas de migración examinados cumplen política aportada, sin claro/reversible/hash rápido. |
| F04.I06 Preparar registros y alertas | A+S | M02, M11 | Registros contienen correlación y decisión sin secretos, con restricciones de acceso/edición y evidencia de alerta. |
| F04.I07 Verificar el entorno | A+M | M06, M11 | Exposición, parches y recuperación se contrastan con baseline/evidencia. Adecuación al riesgo se revisa. |
| F04.P01 Acceso horizontal | A | M05 | Dos titulares/tenants no acceden ni modifican recursos ajenos en operaciones simples, anidadas y masivas soportadas. |
| F04.P02 Escalamiento y revocación | A | M05, M11 | Rol inferior, atributo alterado y sesión/permisos revocados no habilitan acciones administrativas, incluidas cuentas de servicio. |
| F04.P03 Criptografía | A | M11 | Certificado inválido, descifrado ajeno y ciphertext alterado fallan, y rotación sintética conserva accesos autorizados. |
| F04.P04 Registros | A | M02, M11 | Canarios/credenciales sintéticos no se filtran y una cuenta sin permiso no modifica registros de prueba. |
| F04.P05 Recuperación | A+M | M06 | Restauración sintética conserva consistencia/permisos y se compara con RPO/RTO aportados, cuyas metas se revisan humanamente. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F04.I01**: Definir el contexto de autorización. Identificar al usuario o servicio por un mecanismo validado y obtener sus permisos desde una fuente confiable. Recuperar el propietario y la organización del recurso desde el servidor. No confiar en un rol, identificador de organización o condición de propietario enviada por el cliente.
- **F04.I02**: Aplicar permisos por operación. Comprobar lectura, modificación, eliminación, búsqueda y exportación por separado. Filtrar campos de entrada y salida y limitar consultas al ámbito autorizado. Cubrir tareas de soporte, servicios internos y operaciones por lotes. Documentar si una denegación responde como recurso inexistente para evitar revelar su existencia.
- **F04.I03**: Administrar identidades y privilegios. Separar cuentas humanas, de servicio y de despliegue. Aplicar mínimo privilegio y MFA al personal privilegiado según el perfil aprobado. Retirar credenciales, sesiones y permisos al terminar la relación o cambiar funciones. Probar la revocación efectiva, no sólo el cambio en un directorio.
- **F04.I04**: Proteger claves y comunicaciones. Mantener inventario criptográfico y usar bibliotecas mantenidas. Configurar transporte y validación de certificados según una política aprobada. Guardar secretos fuera del código. Para cifrado en reposo, separar claves y permisos de descifrado, registrar su versión y ensayar rotación y recuperación. Cifrar no reemplaza la autorización.
- **F04.I05**: Tratar contraseñas de manera específica. Utilizar una función de derivación adecuada para contraseñas con sal y parámetros aprobados. No almacenar contraseñas en claro, con cifrado reversible o mediante un resumen rápido genérico. Verificar la biblioteca y la migración de credenciales existentes [owaspASVS2025, req. v5.0.0-11.4.2].
- **F04.I06**: Preparar registros y alertas. Registrar operación, actor referenciado, recurso referenciado, decisión, regla y correlación. Excluir contraseñas, claves, tokens completos y cuerpos sensibles. Restringir acceso y modificación, sincronizar tiempos y probar alertas sobre denegaciones anómalas [owaspAutorizacion,owaspRegistros,owaspClaves].
- **F04.I07**: Verificar el entorno. Reducir exposición de servicios, aplicar parches por riesgo y ensayar restauración aislada. Mantener objetivos de recuperación aprobados y medir los valores reales. Programar revisión tras cambios de arquitectura, privilegios, dependencias o incidentes.
- **F04.P01**: Acceso horizontal. Crear dos usuarios y dos organizaciones con recursos propios. Cambiar identificadores en consulta, modificación, eliminación y exportación. El usuario ajeno no obtiene datos ni genera cambios. Repetir con recursos anidados y operaciones masivas.
- **F04.P02**: Escalamiento y revocación. Invocar funciones administrativas con un rol inferior, alterar campos de rol y reutilizar una sesión después de retirar permisos. Debe denegarse en servidor. Comprobar también cuentas de servicio y cachés de permisos.
- **F04.P03**: Criptografía. Intentar una conexión con certificado inválido, utilizar una identidad sin permiso de descifrado y alterar un texto cifrado de prueba cuando el mecanismo elegido autentique su integridad. Debe fallar sin revelar claves o datos. Rotar una clave en un entorno controlado y comprobar datos nuevos y anteriores.
- **F04.P04**: Registros. Inyectar credenciales y marcadores personales sintéticos en rutas normales y de error. Buscar valores completos en todos los destinos de observabilidad. Intentar modificar registros con una cuenta de aplicación sin ese permiso.
- **F04.P05**: Recuperación. Restaurar una copia de prueba y medir tiempo, consistencia, permisos y pérdida de datos frente a los objetivos aprobados. El informe distingue éxito de la restauración, cumplimiento de objetivos y brechas pendientes.

### F05. Retención, supresión y bloqueo

Entradas: reglas de retención/excepción, mapa de copias, órdenes y perfil de reloj/restore.

Evidencia: estados por destino, búsquedas de residuos, duplicados, excepciones y replay.

Revisión humana residual: causal, plazo legal, excepción y anonimización.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F05.I01 Definir la política de conservación | A+M | M06, M09 | Regla aporta disparador, duración, acción y excepciones. Fechas se comparan contra la regla, la duración legal la revisa persona. |
| F05.I02 Construir el mapa de copias | A+S | M01, M06, M09 | Todos los destinos del mapa tienen mecanismo y estado observado o limitación, incluidos copias y encargados. |
| F05.I03 Aplicar primero la restricción operativa necesaria | A | M05, M09 | Restricción vigente impide usos prohibidos en API, exportador y trabajos diferidos examinados antes de eliminación. |
| F05.I04 Ejecutar un trabajo trazable e idempotente | A | M09 | Misma orden sintética conserva ID/alcance, registra intentos/destinos y no informa éxito con pendientes. |
| F05.I05 Gestionar excepciones | A+M | M05, M09 | Subconjunto exceptuado queda separado y restringido con decisión/revisión aportadas, sin presentarlo como eliminado. |
| F05.I06 Controlar respaldos y restauración | A+M | M06, M09 | Restore aislado aplica restricciones posteriores antes de acceso y declara ciclo de copias. Retención propia requiere revisión. |
| F05.I07 Reconciliar y reportar | A+M | M06, M09 | Búsqueda y recibos coinciden con estados por destino. Anonimización y certeza externa requieren evaluación humana. |
| F05.P01 Cobertura de copias | A | M05, M09 | Marcadores del titular sintético no son accesibles para usos prohibidos en todos los destinos examinados. |
| F05.P02 Fallos y repetición | A | M09 | Destino caído queda pendiente tras orden duplicada, reintento no daña titular de control y resultado se actualiza al recuperarse. |
| F05.P03 Tarea atrasada y bloqueo | A | M05, M09 | Exportación encolada antes del bloqueo se deniega al ejecutar después, también en batch/analítica soportados. |
| F05.P04 Restauración | A | M06, M09 | Restore anterior a la supresión no sirve marcadores y mantiene estado explícito de copias por expirar. |
| F05.P05 Excepción | A+M | M05, M09 | Subconjunto retenido por excepción de prueba está separado y restringido y no se declara borrado. Causal es humana. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F05.I01**: Definir la política de conservación. Para cada conjunto de datos registrar finalidad, evento que inicia el plazo, duración aprobada, acción al vencer, responsable y excepciones. El vencimiento no se calcula a partir de una fecha arbitraria de actualización que pueda prolongar indefinidamente la conservación.
- **F05.I02**: Construir el mapa de copias. Incluir base principal, réplicas, índices, cachés, archivos, colas, exportaciones, registros, dispositivos y encargados. Registrar el mecanismo de localización y la capacidad real de borrado o restricción por destino.
- **F05.I03**: Aplicar primero la restricción operativa necesaria. Tras validar una decisión de bloqueo o supresión, impedir nuevas lecturas o usos prohibidos en API, tareas y exportadores. Conservar la referencia mínima necesaria para que trabajos retrasados o datos restaurados no reactiven esos usos.
- **F05.I04**: Ejecutar un trabajo trazable e idempotente. Asignar identificador de operación y registrar estado por destino, intento, resultado, error y próxima revisión. Duplicar el trabajo no debe repetir efectos destructivos sobre otros titulares. Los fallos se reintentan con límites y escalamiento, sin marcar la solicitud como terminada mientras existan destinos pendientes.
- **F05.I05**: Gestionar excepciones. Si una obligación exige conservar parte de los datos, separar ese conjunto y restringir usos a la finalidad autorizada. Guardar fundamento, fecha de revisión y aprobador. Un estado de conservación excepcional no debe presentarse al titular como eliminación completa.
- **F05.I06**: Controlar respaldos y restauración. Documentar la posibilidad de borrado selectivo y el ciclo de expiración. Antes de reabrir un respaldo restaurado, aplicar el registro de supresiones y bloqueos posteriores a su fecha. Proteger ese registro y revisar sus propias necesidades de conservación.
- **F05.I07**: Reconciliar y reportar. Buscar residuos accesibles y revisar confirmaciones de encargados. Emitir un informe por destino con eliminado, bloqueado, conservado por excepción, pendiente o fallido. La anonimización requiere evaluar reidentificación y no se acredita únicamente sustituyendo un identificador por un resumen criptográfico.
- **F05.P01**: Cobertura de copias. Crear un titular sintético con marcadores en cada destino inventariado. Aprobar la operación, ejecutarla y repetir búsquedas desde la API y desde las funciones administrativas autorizadas. No deben existir usos activos contrarios a la decisión.
- **F05.P02**: Fallos y repetición. Desconectar un destino y ejecutar dos veces la misma solicitud. Debe conservarse un único alcance de operación y mostrarse el destino pendiente. Al recuperarlo, debe finalizar sin afectar al titular de control.
- **F05.P03**: Tarea atrasada y bloqueo. Encolar una exportación antes de bloquear, aplicar el bloqueo y ejecutar después. Debe denegarse la acción prohibida. Comprobar el mismo comportamiento en procesos masivos y analítica.
- **F05.P04**: Restauración. Recuperar una copia anterior a la supresión en un entorno aislado. Aplicar restricciones antes de habilitar accesos y comprobar que no se sirven los marcadores suprimidos. Registrar qué copias siguen pendientes de expiración.
- **F05.P05**: Excepción. Conservar un subconjunto autorizado por una regla de prueba aprobada. Debe quedar separado, con permisos limitados y estado explícito. El informe no debe afirmar que se eliminó ese subconjunto.

### F06. Derechos y plazos

Entradas: casos/derechos aplicables, reglas temporales, decisiones y perfiles de identidad/entrega.

Evidencia: ingreso original, resultados por fuente, tiempos comparados y accesos de entrega.

Revisión humana residual: identidad proporcional, representación, alcance y respuesta.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F06.I01 Registrar el ingreso | A | M07 | Folio e ingreso original no cambian al derivar y el historial conserva decisiones y comunicaciones examinadas. |
| F06.I02 Verificar identidad de forma proporcional | A+M | M05, M07 | Casos ajenos o de representación no aprobada no obtienen datos. Proporcionalidad y facultades se revisan humanamente. |
| F06.I03 Configurar el cómputo | A+M | M07 | Regla temporal versionada, causal y calendario producen fechas/alertas de referencia. Validez de las reglas requiere persona. |
| F06.I04 Localizar y resolver por derecho | A+M | M05, M07, M09 | Derechos aplicables localizan fuentes, propagan rectificación y ejecutan restricciones según perfil, sin reponer datos por eventos viejos. |
| F06.I05 Preparar la respuesta | A+M | M05, M07 | Archivo/canal de respuesta excluyen terceros y enlaces ajenos/vencidos, con revisión del alcance y excepciones. |
| F06.I06 Cerrar con evidencia | A+M | M07, M09 | Respuesta enviada se distingue de ejecución completa y terceros pendientes quedan explícitos. Decisión de cierre es humana. |
| F06.P01 Identidad y representación | A+M | M05, M07 | Identidad ajena, representación insuficiente y enlace de otro caso no entregan datos según escenarios aprobados. |
| F06.P02 Cobertura funcional | A+M | M05, M07, M09 | Cada derecho aplicable produce efecto esperado en fuentes incluidas sin afectar titulares de control. Aplicabilidad se aporta. |
| F06.P03 Límites temporales | A+M | M07 | Fronteras de ingreso, reasignación y vencimiento coinciden con fixtures temporales independientes y atraso genera alerta. |
| F06.P04 Fallo de integración | A | M07, M09 | Repositorio/proveedor caído conserva folio, ingreso, alcance y pendiente, permitiendo observar reintento sin cierre falso. |
| F06.P05 Entrega | A | M05, M07 | Entrega válida funciona y sesión ajena/enlace vencido fallan, sin datos ajenos ni contenido personal en logs. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F06.I01**: Registrar el ingreso. Asignar folio, canal, fecha y hora de recepción en servidor, derecho solicitado y referencia del solicitante. Proteger la marca original. Mantener historial de derivaciones, requerimientos, decisiones y comunicaciones.
- **F06.I02**: Verificar identidad de forma proporcional. Reutilizar mecanismos adecuados existentes cuando sea posible y contemplar un canal alternativo. Recoger sólo los antecedentes necesarios. Para representantes, registrar la validación de facultades y sus límites, evitando entregar información al solicitante antes de resolverla.
- **F06.I03**: Configurar el cómputo. Implementar reglas versionadas con plazo aplicable, unidad temporal, calendario y condiciones aprobadas. Toda suspensión, ampliación o rechazo necesita causal y actor autorizado. Agregar alertas antes del vencimiento y una vista de solicitudes atrasadas.
- **F06.I04**: Localizar y resolver por derecho. Consultar las fuentes y encargados asociados al titular. Para acceso y portabilidad, reunir el conjunto aprobado. Para rectificación, propagar la corrección y prevenir reposición por eventos antiguos. Para supresión, oposición y bloqueo, ejecutar las reglas de F05 y conservar el estado real.
- **F06.I05**: Preparar la respuesta. Revisar datos de terceros, excepciones y alcance antes de entregar. Generar el formato acordado para el derecho correspondiente y usar un canal seguro con acceso restringido y vigencia definida. No enviar exportaciones personales a una dirección sin validar.
- **F06.I06**: Cerrar con evidencia. Distinguir respuesta emitida de acción técnica completada. Registrar entrega, resultado por sistema, decisión y responsable. Un encargado desconectado genera seguimiento y escalamiento, no cierre automático satisfactorio.
- **F06.P01**: Identidad y representación. Intentar solicitar y descargar datos de otro titular, presentar representación insuficiente y utilizar un enlace de entrega ajeno. Ninguna variante debe revelar información personal.
- **F06.P02**: Cobertura funcional. Ejecutar acceso, rectificación, supresión, oposición, bloqueo y portabilidad sobre datos sintéticos según su aplicabilidad. Comparar el resultado con el inventario y comprobar que no incluye titulares de control.
- **F06.P03**: Límites temporales. Usar un reloj de prueba para simular ingreso en días y horas límite, reasignación y vencimiento. Comparar con casos de referencia aprobados por Privacidad. Reasignar no debe reiniciar el plazo y un atraso debe generar alerta.
- **F06.P04**: Fallo de integración. Detener un encargado o un repositorio. La solicitud conserva folio, ingreso y alcance, identifica la brecha y permite reintento. La respuesta distingue información disponible de tareas pendientes.
- **F06.P05**: Entrega. Descargar con identidad válida y luego intentar con otra sesión o un enlace vencido. Validar que el archivo no contiene datos ajenos y que el acceso queda registrado sin almacenar su contenido en los registros.

### F07. Vulneraciones de seguridad

Entradas: guion/señales de prueba, expediente/cronología, permisos y decisiones aportadas.

Evidencia: alerta recibida, folio, correlación, integridad/acceso y antecedentes de recuperación.

Revisión humana residual: alcance incierto, comunicaciones, coordinación y decisiones.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F07.I01 Preparar detecciones verificables | A+S | M02, M06, M12 | Señales declaradas tienen condición/origen/receptor y una simulación prueba recepción, no sólo configuración de alerta. |
| F07.I02 Abrir un expediente único | A+S | M12 | Expediente aportado conserva folio, detección, versiones, asignación, fuentes y hechos/estimaciones separados cuando son estructurados. |
| F07.I03 Contener sin destruir antecedentes | S+M | M11, M12 | Evidencia de contención preserva antecedentes y actor/tiempo. Procedencia y suficiencia de la acción requieren revisión. |
| F07.I04 Determinar el alcance | S+M | M01, M12 | Servicios/categorías/período/encargados enlazan a evidencia y estimaciones trazables. El alcance real incierto lo revisa persona. |
| F07.I05 Gestionar las comunicaciones | A+M | M12 | Metadatos de decisión y constancias de comunicación corresponden al expediente. Destinatarios, causal y oportunidad son humanos. |
| F07.I06 Recuperar y aprender | A+M | M06, M12 | Ensayo de recuperación y referencias a acciones/riesgo/ANF están presentes y coherentes. Eficacia global se revisa. |
| F07.P01 Simulación de extracción | A+S | M02, M12 | Señal sintética produce recepción, folio, contexto y asignación en sistemas existentes de prueba, midiendo tiempos internos. |
| F07.P02 Pérdida y alteración | A+S | M06, M12 | Simulación aislada de pérdida/alteración conserva evidencia y diferencia de recuperación frente a baseline. |
| F07.P03 Incidente de un encargado | S+M | M12 | Aviso sintético incompleto del proveedor tiene revisión, solicitud de antecedentes y decisión documentadas en evidencia aportada. |
| F07.P04 Protección de evidencia | A+S | M05, M11, M12 | Cuenta de prueba sin permiso no lee/edita expediente y evidencia disponible permite reconstruir eventos sin secretos. |
| F07.P05 Ejercicio de decisión | M | M12 | El ejercicio humano aportado tiene decisión, comunicación de ensayo y pendientes. El MCP no emite ni juzga esa decisión. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F07.I01**: Preparar detecciones verificables. Definir señales sobre accesos indebidos, extracción masiva, pérdidas, alteraciones y fallos de respaldo. Para cada señal documentar origen, condición, receptor y procedimiento. Comprobar que una alerta llega a una persona o sistema atendido.
- **F07.I02**: Abrir un expediente único. Registrar hora de detección, hechos conocidos, aplicaciones y versiones, fuentes de evidencia, personas asignadas y cronología. Distinguir hechos confirmados, estimaciones e hipótesis para no presentar datos incompletos como conclusiones.
- **F07.I03**: Contener sin destruir antecedentes. Revocar credenciales o aislar componentes según el escenario aprobado. Conservar registros y configuraciones pertinentes con integridad y acceso limitado. Documentar acciones, actor y hora. Evitar borrar instancias o rotar elementos de forma que se pierda la evidencia necesaria sin registrar la decisión.
- **F07.I04**: Determinar el alcance. Relacionar servicios, categorías de datos, posibles titulares, período y encargados afectados. Mantener estimaciones revisables y su método. No crear una copia indiscriminada de todos los datos personales como expediente de investigación.
- **F07.I05**: Gestionar las comunicaciones. Preparar los antecedentes requeridos y enviarlos al responsable de decidir. Registrar destinatario, contenido aprobado, hora y constancia de envío, además de decisiones fundamentadas de no comunicar. En el caso de un encargado, contemplar su aviso al responsable. Los plazos o expresiones temporales aplicables deben validarse para Chile.
- **F07.I06**: Recuperar y aprender. Validar el servicio restaurado, vigilar recurrencia y abrir correcciones con responsable. Actualizar riesgo, ANF y ASC cuando el incidente revele rutas o controles no contemplados.
- **F07.P01**: Simulación de extracción. Utilizar datos sintéticos para activar la señal acordada. Deben recibirse alerta, folio, contexto y asignación. Medir tiempos internos sin atribuirlos a un plazo legal no validado.
- **F07.P02**: Pérdida y alteración. Simular indisponibilidad y modificación indebida en un entorno aislado. Debe conservarse evidencia del hecho y de la recuperación, identificando diferencias frente a la línea base.
- **F07.P03**: Incidente de un encargado. Introducir un aviso de proveedor con información incompleta. El equipo debe solicitar antecedentes, identificar tratamientos afectados y mantener una decisión documentada sobre escalamiento y comunicación.
- **F07.P04**: Protección de evidencia. Intentar acceder o modificar el expediente con una cuenta de desarrollo sin ese permiso. Debe denegarse. Revisar que los registros preservados permiten reconstruir la cronología sin divulgar secretos.
- **F07.P05**: Ejercicio de decisión. Ejecutar una simulación guiada con Seguridad, Operaciones y Privacidad. Obtener una decisión revisada, comunicación de prueba cuando corresponda y lista de acciones pendientes con responsables.

### F08. Encargados y cadena de suministro

Entradas: inventario proveedor, contrato técnico/instrucciones, destinos y cuentas de integración.

Evidencia: captura sintética, decisiones/recibos, permisos, rotación, baja y residuos.

Revisión humana residual: contratos, transferencias y certeza de evidencia externa.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F08.I01 Inventariar la integración real | A+M | M01, M10 | Inventario técnico de integración coincide con datos, SDK, destinos y regiones declaradas, sujeto a revisión contractual/ubicación efectiva. |
| F08.I02 Minimizar el contrato técnico | A+M | M01, M05, M10 | Campos y operaciones observados no exceden contrato técnico y captura opcional deshabilitada se respeta. Necesidad se revisa. |
| F08.I03 Restringir identidades y destinos | A+S | M05, M10, M11 | Credenciales/entornos, permisos mínimos y destinos se contrastan con baseline y casos sintéticos de operación ajena/rotación. |
| F08.I04 Revisar cambios | A+M | M01, M08, M10 | Nuevo subencargado, región, soporte o dato tiene revisión aportada y efecto preventivo observado. Garantía jurídica es humana. |
| F08.I05 Conservar capacidad de supervisión | A+M | M07, M10, M12 | Registros, contacto y evidencia de incidentes/derechos están vinculados. Suficiencia de supervisión no se deduce de su presencia. |
| F08.I06 Ejecutar la salida | A+M | M05, M09, M10, M11 | Baja sintética detiene tareas/accesos y configuración vieja no recupera uso, con estados reales de devolución/supresión. |
| F08.P01 Alcance de datos | A | M01, M10 | Captura autorizada con datos sintéticos transmite exclusivamente campos/finalidad incluidos en el contrato técnico. |
| F08.P02 Nuevo destino | A+M | M08, M10 | Destino o región nuevos no reciben datos antes de revisión y una alerta posterior no se cuenta como prevención. |
| F08.P03 Credenciales | A | M05, M11 | Cuenta de integración no ejecuta operación ajena y credencial sintética anterior deja de servir tras rotación/revocación. |
| F08.P04 Terminación y derechos | A+M | M05, M09, M10 | Baja de proveedor de prueba cesa accesos/jobs y supresión tiene estado por copia y evidencia o pendiente explícito. |
| F08.P05 Cambio de condiciones | A+M | M08, M10 | Cambio sintético de subencargado requiere revisión antes de activación. Validez de esa revisión permanece humana. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F08.I01**: Inventariar la integración real. Registrar servicio, proveedor y subencargados, categorías de datos, finalidades, API, bibliotecas, regiones de procesamiento, soporte remoto, copias y contactos. Contrastar las condiciones del acuerdo con lo que efectivamente envía y almacena la aplicación.
- **F08.I02**: Minimizar el contrato técnico. Definir atributos y operaciones permitidos. Deshabilitar captura, telemetría o funcionalidades del proveedor que no sean necesarias y estén sin aprobación. Evitar enviar objetos completos por comodidad de integración.
- **F08.I03**: Restringir identidades y destinos. Usar credenciales separadas por integración y entorno, con permisos mínimos y rotación. Aplicar restricciones de salida cuando la plataforma lo permita. Distinguir destino de red y ubicación efectiva del tratamiento, que no se deduce sólo del nombre de dominio.
- **F08.I04**: Revisar cambios. Un subencargado, región, acceso de soporte o conjunto de datos nuevo reabre la revisión antes de habilitar el flujo. Si aparece un tratamiento internacional, activar C24 y conservar la decisión sobre el mecanismo jurídico aplicable.
- **F08.I05**: Conservar capacidad de supervisión. Mantener registros de acceso y entrega, mecanismo de notificación de incidentes y procedimiento para solicitudes de derechos. Verificar periódicamente que instrucciones, configuración y flujos siguen coincidiendo.
- **F08.I06**: Ejecutar la salida. Al terminar el vínculo, detener tareas, retirar acceso de soporte y revocar secretos, sesiones y cuentas. Coordinar devolución o supresión y conservar su resultado por repositorio. Comprobar que una integración antigua no recupera acceso mediante una copia de configuración.
- **F08.P01**: Alcance de datos. Interceptar en un entorno autorizado el envío de registros sintéticos al proveedor. Comparar campos y finalidad con la lista aprobada. Ningún atributo adicional debe transmitirse.
- **F08.P02**: Nuevo destino. Cambiar la configuración por un destino o región no aprobados. Debe bloquearse el flujo o la liberación hasta resolverlo. Comprobar que no se considera suficiente una alerta emitida después de transferir los datos.
- **F08.P03**: Credenciales. Invocar una operación ajena al encargo con la cuenta de integración. Debe denegarse. Rotar y revocar credenciales, y comprobar que las anteriores dejan de servir según el mecanismo documentado.
- **F08.P04**: Terminación y derechos. Ejecutar la baja de un proveedor de prueba y una solicitud sintética de supresión. Deben cesar accesos y tareas, identificarse copias pendientes y conservarse confirmación del resultado o una desviación abierta.
- **F08.P05**: Cambio de condiciones. Simular la notificación de un nuevo subencargado. La revisión debe abrirse y la configuración afectada no puede activarse como un cambio rutinario sin aprobación.

### F09. EIPD y categorías especiales

Entradas: clasificación/EIPD aportadas, medidas, perfiles de edad/sensores/modelo y canal humano.

Evidencia: vínculos de alcance, permisos, canarios, versiones y recepción de revisión.

Revisión humana residual: aplicabilidad/suficiencia EIPD, reglas jurídicas y autoridad efectiva.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F09.I01 Registrar indicadores de aplicabilidad | A+M | M01, M12 | Clasificación aporta población, escala, datos explícitos/inferidos y destinos. El supuesto de aplicabilidad se decide por persona. |
| F09.I02 Vincular la EIPD | A+M | M08, M12 | EIPD referenciada corresponde a alcance, revisión, medidas y pruebas aportadas. Procedencia/suficiencia permanecen humanas. |
| F09.I03 Implementar controles por categoría | A+M | M02, M05, M10 | Datos de salud/biometría sólo aparecen en accesos, copias y destinos permitidos por perfil. Condiciones jurídicas se revisan. |
| F09.I04 Resolver edad y representación | A+M | M05, M08, M12 | Fronteras de edad/representación se ensayan contra reglas aportadas, separando permiso OS de identidad y fundamento. |
| F09.I05 Controlar ubicación y sensores | A+M | M02, M05, M10 | Permiso, precisión, frecuencia y segundo plano coinciden con perfil y rechazo no activa captura alternativa en plataforma soportada. |
| F09.I06 Dar soporte a garantías de automatización | A+M | M05, M12 | Versión modelo/regla y canal de revisión tienen trazabilidad y acceso probado. Explicación/autoridad efectiva se revisan por persona. |
| F09.I07 Reabrir ante cambios | A+M | M01, M08, M10, M12 | Cambio material tiene revisión correspondiente y condición previa se observa antes de activación, sin juzgar su suficiencia. |
| F09.P01 Condición previa ausente | A+M | M08, M12 | Caso declarado sujeto a EIPD no activa función cuando falta aprobación pertinente o es de otro alcance. |
| F09.P02 Permisos y exposición | A | M02, M05, M10 | Permiso rechazado y acceso ajeno se respetan y marcadores especiales no se filtran a logs/copias/terceros examinados. |
| F09.P03 Edad y representación | A+M | M05, M08 | Antes/en/después de límites de edad y excepciones se comportan según perfil aprobado, sin umbral jurídico inventado. |
| F09.P04 Cambio de modelo | A+M | M01, M12 | Cambio de modelo conserva versión/explicación correcta y evidencia de revisión cuando afecta al tratamiento. |
| F09.P05 Canal humano | A+M | M05, M12 | Solicitud sintética de revisión alcanza canal existente y protege expediente. Facultad real y decisión corresponden a persona. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F09.I01**: Registrar indicadores de aplicabilidad. En la ficha del tratamiento documentar población, datos explícitos o inferidos, escala, finalidades, tecnologías, automatización y destinos. Mantener pendiente cualquier clasificación no resuelta y solicitar revisión, en lugar de asumir que no aplica.
- **F09.I02**: Vincular la EIPD. Conservar referencia, versión, alcance, aprobador, medidas y fecha de revisión del documento. Relacionar cada medida con un requisito, ASC y prueba. Antes de activar la operación, comprobar que la versión evaluada cubre los datos y arquitectura que se van a desplegar.
- **F09.I03**: Implementar controles por categoría. Para salud y biometría, limitar datos, accesos y exposición según las condiciones aprobadas. Evitar almacenar muestras o plantillas innecesarias. Revisar registros, copias y bibliotecas que puedan transmitirlas fuera del alcance.
- **F09.I04**: Resolver edad y representación. Configurar reglas aprobadas para edades, responsables y canales de verificación. Separar el permiso del sistema operativo, la identidad del usuario y el fundamento del tratamiento. Ninguno de esos elementos reemplaza automáticamente a los otros.
- **F09.I05**: Controlar ubicación y sensores. Definir precisión, frecuencia, uso en segundo plano y conservación necesarios. Solicitar permisos en el momento pertinente y manejar su rechazo sin activar capturas alternativas no aprobadas. Inspeccionar el envío realizado por bibliotecas de terceros.
- **F09.I06**: Dar soporte a garantías de automatización. Registrar versión de modelo o regla, entradas referenciadas y resultado de la decisión. Habilitar explicación y solicitud de revisión o intervención humana conforme al supuesto aplicable. La persona revisora debe disponer de información y autoridad para actuar, no sólo recibir un correo automático.
- **F09.I07**: Reabrir ante cambios. Una nueva categoría, población, modelo, permiso o proveedor exige revisar el alcance de evaluación y las medidas. Mantener inactiva la función afectada mientras falte una condición previa exigible.
- **F09.P01**: Condición previa ausente. Configurar un caso definido por Privacidad como sujeto a EIPD y omitir su aprobación o presentar una versión para otro alcance. La activación debe detenerse e identificar lo que falta.
- **F09.P02**: Permisos y exposición. Rechazar el permiso de ubicación, intentar acceso no autorizado a datos especiales y buscar marcadores sintéticos en registros, copias y terceros. Deben respetarse las restricciones en servidor y cliente.
- **F09.P03**: Edad y representación. Probar los límites y excepciones del perfil aprobado con identidades sintéticas. Verificar comportamiento antes, en y después del límite sin inventar una edad universal en el código.
- **F09.P04**: Cambio de modelo. Sustituir la versión de una regla automatizada. Debe conservarse trazabilidad de decisiones anteriores y abrir revisión cuando cambie el tratamiento. No debe generarse una explicación correspondiente a otra versión.
- **F09.P05**: Canal humano. Solicitar revisión de una decisión sintética. Debe asignarse a una persona facultada, permitir consultar los antecedentes autorizados, registrar su decisión y comunicar el resultado. Comprobar que un tercero no accede al expediente.

### F10. Desarrollo seguro y liberación

Entradas: diff, manifiesto commit/artefacto/configuración, reportes de análisis y revisión/retest.

Evidencia: hashes/contextos, reportes con versión/alcance y casos de regresión/reversión.

Revisión humana residual: calidad de revisión, excepciones y decisión operativa.

| Punto / origen | Modo | Checks | Predicado o comprobación |
| --- | --- | --- | --- |
| F10.I01 Revisar el cambio antes de construir | A+M | M01, M08, M10 | Diff de campos/destinos/dependencias tiene requisitos y versión normativa aportados. Impacto y aprobación se revisan humanamente. |
| F10.I02 Implementar con revisión | A+S | M01, M05, M11, M12 | Evidencia de revisión y configuración de ramas/cuentas existe y coincide con cambio crítico. Calidad de revisión se confirma. |
| F10.I03 Preparar entornos y datos | A+M | M03, M11 | Credenciales/configuración separadas, datos sintéticos y artefactos sin secretos cumplen baseline. Uso excepcional de datos reales se revisa. |
| F10.I04 Ejecutar un conjunto definido de verificaciones | A+S | M01, M02, M03, M04, M05, M06, M07, M08, M09, M10, M11, M12 | Reportes o ejecuciones de SAST/SCA/secretos/configuración y casos pertinentes tienen versión, parámetros, alcance y evidencia válida. |
| F10.I05 Tratar hallazgos | A+M | M12 | Hallazgos/correcciones/retests se relacionan y una excepción no se presenta como cumplimiento. Validez y prioridad requieren persona. |
| F10.I06 Vincular revisión y artefacto | A | M01, M12 | Commit, digest de artefacto, configuración y entorno coinciden entre pruebas y revisión aportada, señalando cambios posteriores. |
| F10.I07 Comenzar bajo demanda y automatizar después | S | M01, M12 | Evidencia demuestra ejecución bajo demanda y límites MCP declarados. El verificador no implanta pipeline ni presume uno existente. |
| F10.I08 Supervisar tras la liberación | A+M | M06, M11, M12 | Ensayos aportados de operación/reversión identifican controles, versión y límites de migraciones. Decisión de revertir es humana. |
| F10.P01 Nuevo tratamiento encubierto | A+M | M01, M08, M10 | Campo/destino añadido sin inventario produce discrepancia y ausencia de revisión pertinente en el reporte. |
| F10.P02 Artefacto no revisado | A | M01, M12 | Artefacto/revisión obligatoria ausentes o distintos se detectan en la evidencia, sin ejecutar ni autorizar liberación. |
| F10.P03 Hallazgos controlados | A+S | M11 | Fixtures de secreto sintético y dependencia vulnerable contra snapshot declarado son detectadas, con exclusiones y falsos positivos visibles. |
| F10.P04 Corrección y regresión | A | M05 | Tras corrección, caso negativo deniega y caso positivo funciona sobre el mismo artefacto/contexto examinado. |
| F10.P05 Repetibilidad y operación | A+M | M06, M12 | Repeticiones identifican entradas/entorno/herramienta y evidencia de rollback explica cambios irreversibles, sujeto a revisión humana. |

Texto de origen de cada punto para precisar alcance y escenarios:

- **F10.I01**: Revisar el cambio antes de construir. Incorporar a la tarea finalidad, campos, permisos, destinos, dependencias y efecto sobre conservación o derechos. Un campo, biblioteca o proveedor nuevo puede requerir actualizar el ANF y el aviso. Seleccionar requisitos ASVS, MASVS o TCASVS con versión e identificador exactos.
- **F10.I02**: Implementar con revisión. Vincular el cambio a su requisito y revisar validación de entrada, autorización, manejo de errores y exposición de datos. Separar la persona que implementa de quien revisa cambios críticos según la política definida. Proteger ramas, cuentas y secretos del repositorio.
- **F10.I03**: Preparar entornos y datos. Separar credenciales y configuración de desarrollo, prueba y producción. Usar datos sintéticos como opción inicial. Cualquier uso excepcional de datos reales debe tener aprobación y salvaguardas específicas. Comprobar que compilaciones y diagnósticos no empaquetan credenciales o archivos internos.
- **F10.I04**: Ejecutar un conjunto definido de verificaciones. Incluir análisis estático, dependencias, secretos y configuración según las tecnologías presentes. Añadir las pruebas de autorización, consentimiento, minimización, derechos, supresión y recuperación aplicables. Cada ejecución identifica herramienta y versión, parámetros, alcance y datos de prueba.
- **F10.I05**: Tratar hallazgos. Registrar evidencia, reproducibilidad, impacto, responsable y condición de corrección. Una señal asistida requiere confirmación. La excepción interna tiene alcance y vencimiento, pero no convierte una obligación legal incumplida en satisfecha. Repetir la comprobación tras corregir.
- **F10.I06**: Vincular revisión y artefacto. Identificar revisión del repositorio, artefacto, configuración y entorno. Conservar un manifiesto de verificaciones y aprobaciones. Antes de desplegar, comprobar que corresponden a esa versión. Un cambio posterior exige revisar las pruebas afectadas.
- **F10.I07**: Comenzar bajo demanda y automatizar después. Al inicio, ejecutar las herramientas y revisiones mediante un procedimiento controlado, con invocaciones MCP cuando estén implementadas. Posteriormente incorporar comprobaciones deterministas a CI/CD. Las decisiones jurídicas y los casos asistidos mantienen revisión humana.
- **F10.I08**: Supervisar tras la liberación. Comprobar controles esenciales, alertas y capacidad de reversión. Si se revierte una versión con migraciones o datos nuevos, revisar qué operaciones siguen siendo seguras y qué cambios de datos no se revierten automáticamente.
- **F10.P01**: Nuevo tratamiento encubierto. Añadir un campo o destino a un cambio sin actualizar inventario ni requisito. La revisión o comparación de esquemas debe detectarlo y dejar la liberación pendiente.
- **F10.P02**: Artefacto no revisado. Intentar liberar una versión distinta de la probada o con una revisión obligatoria ausente. El procedimiento manual o el control automatizado debe rechazarla y registrar el motivo.
- **F10.P03**: Hallazgos controlados. Introducir en un repositorio de prueba un secreto sintético y una dependencia vulnerable seleccionada para el ensayo. La comprobación debe detectar los casos previstos sin divulgar credenciales reales. Verificar el tratamiento de falsos positivos y las exclusiones documentadas.
- **F10.P04**: Corrección y regresión. Corregir una autorización defectuosa y repetir tanto la prueba negativa como un acceso válido. Debe impedirse el acceso indebido y mantenerse la funcionalidad autorizada.
- **F10.P05**: Repetibilidad y operación. Repetir las verificaciones sobre el mismo artefacto y configuración. Las diferencias de resultado deben explicarse por datos, entorno o herramientas identificados. Ensayar la reversión y registrar los límites cuando existan cambios de datos irreversibles.


## 36. Alcance obligatorio confirmado por el usuario

**El alcance funcional ya está definido en el proyecto. El MCP debe implementar todas las validaciones automatizables de los controles legales y todas las comprobaciones OWASP seleccionadas y validables en la memoria, para aplicaciones web, API, móviles y de escritorio.**

No se pide al usuario volver a seleccionar los controles que ya definió. La matriz de obligación C01 a C27, las verificaciones M01 a M12, las fichas F01 a F10 y la trazabilidad normativa son la fuente obligatoria. Cuando un punto combine parte automática y humana, implementar toda la parte automática y conservar la conclusión humana pendiente.

No reducir la entrega a web/API, a lectura documental o a un único lenguaje. El soporte se organiza en cuatro perfiles obligatorios: `web`, `api`, `mobile` y `desktop`. Móvil y escritorio incluyen las superficies nativas que el proyecto describe. Una API compartida se prueba una vez cuando corresponda, pero eso no cubre almacenamiento, permisos, logs o exposición del cliente nativo.

Las preguntas sobre lenguaje, framework, endpoints o credenciales sólo sirven para configurar los adaptadores y ejecutar contra una aplicación real. No condicionan la inclusión de los controles del proyecto en el diseño y en la entrega del verificador. El agente puede desarrollar el núcleo, los contratos y las pruebas de detectores sin acceder a esa aplicación.

### 36.1 Cuatro clases de situación que no deben confundirse

| Situación | Resultado del verificador | Consecuencia para aceptar el MCP |
| --- | --- | --- |
| Regla del proyecto todavía no implementada | `implementation_gap` en el manifiesto de cobertura del producto. | Impide declarar completa la implementación. |
| Adaptador existe y fue probado, pero no hay acceso a la aplicación concreta | `inconclusive`, motivo `TARGET_ACCESS_MISSING`. | Se distingue capacidad implementada de verificación real no ejecutada. |
| Control no aplicable a un tratamiento concreto, con justificación aportada | `not_applicable_documented`. | No elimina la obligación de soportar la regla cuando aplique a otro tratamiento. |
| Parte no automatizable de una regla | `human_review_status = pending` o revisión aportada con su confianza. | Se conserva y no se transforma en una comprobación automática ficticia. |

`implementation_gap` es estado de construcción del producto, no una nueva conclusión jurídica ni un reemplazo del resultado de una ejecución. `unsupported` sigue siendo una salida válida durante desarrollo o ante una tecnología específica desconocida, pero no permite dar por terminada una familia obligatoria del proyecto.

### 36.2 Entrega completa frente a entregas parciales

Se pueden programar los componentes por etapas. Cada etapa debe indicar cobertura real. No se acepta como entrega final un conjunto de herramientas que deja sin implementación controles definidos como automatizables o que carece por completo de perfil móvil/escritorio.

Para aceptar el producto se exige: regla implementada, lector/adaptador o evaluador pertinente, fixtures favorables y desfavorables, resultado estructurado y trazabilidad en cada capacidad obligatoria. Las pruebas de detector sobre fixtures validan la herramienta. El informe contra una aplicación real se obtiene después con su acceso y configuración, sin atribuirle los resultados de las fixtures.

Los adaptadores pueden trabajar con código, artefactos, configuración, interfaces de prueba o evidencia estructurada. Para cada criterio se fija qué método basta. Un requisito de comportamiento dinámico no se satisface simplemente con aceptar un JSON que diga «pasó». Una evidencia externa válida se etiqueta con ese origen y su alcance de observación.

## 37. Cobertura legal explícita

El catálogo incluye C01 a C27 como objetos propios, con criterio del documento, parte técnica a verificar, M relacionados, referencias a fichas y parte humana. Los controles condicionales también deben tener soporte, aunque no apliquen a la aplicación de ejemplo. En particular, no dejar fuera C25, C26 o C27 por no tener una ficha propia.

Para C25 se verifican reglas aportadas de elegibilidad, plazos y actualización de datos económicos. Para C26 se verifican límites funcionales y de finalidad del perfil público aportado. Para C27 se verifica trazabilidad y consistencia de evidencia técnica de prevención. El MCP no decide causales jurídicas, competencias legales ni certifica un modelo de prevención.

Una misma comprobación técnica puede apoyar varias obligaciones. Mantener enlaces separados y cobertura parcial cuando corresponda. La suma de controles con pruebas favorables no equivale a cumplimiento jurídico integral.

## 38. Perfiles OWASP obligatorios y superficies del proyecto

Los perfiles se basan en las superficies y correspondencias ya descritas en el proyecto. ASVS 5.0.0 aplica a web y servicios/API. MAS/MASVS 2.1.0 y ensayos MASTG corresponden a móvil. TCASVS 5.0.2 corresponde a escritorio, complementado por ASVS en sus servicios remotos cuando existan.

El catálogo de superficie de esta revisión debe implementarse sin sustituir controles nativos por pruebas de backend. La enumeración de superficies no inventa nuevos IDs normativos: conserva las referencias exactas del proyecto cuando existen y las familias seleccionadas cuando el documento las expresa así. El agente debe cotejar la edición oficial y resolver los identificadores de ensayo/requisito al construir el catálogo final, conservando la justificación.

Las correspondencias de familia no autorizan a declarar probado todo ASVS, MASVS o TCASVS. Exigen implementar los predicados técnicos seleccionados del proyecto y registrar qué parte del requisito cubre cada prueba. No se requiere implementar indiscriminadamente todos los requisitos de esos estándares ajenos al alcance definido.

### 38.1 Adaptadores por superficie

Cada superficie declara `source_locator`, `check_ids`, referencias normativas del proyecto, evidencia mínima y `verification_methods`. Debe resolverse a una interfaz normalizada del adaptador. El lector depende del artefacto o plataforma concreta, mientras el predicado y su resultado conservan el contrato común.

Web: inspección de frontend, formularios/DTO, configuración y observación de API/worker/SDK. API: contratos, autenticación, acciones y efectos en servicios de datos. Móvil: artefacto y configuración Android/iOS y, para criterios dinámicos, dispositivo/emulador o evidencia de ensayo verificable. Escritorio: artefacto/configuración del OS y, para criterios dinámicos, ejecución aislada o evidencia verificable del sistema correspondiente.

Declarar las variantes realmente probadas de Android/iOS y OS de escritorio. No se exige afirmar soporte de todos los frameworks existentes ni fingir pruebas de un dispositivo no disponible. Sí se exige que las capacidades previstas de ambos perfiles nativos estén implementadas con contratos, evaluadores y pruebas apropiadas para sus entradas soportadas.

### 38.2 Matriz de aceptación de cobertura

El manifiesto de construcción enumera cada control C, cada punto F, cada check M y cada superficie de los cuatro perfiles. Para cada entrada: `implementation_state`, `executor_id`, `adapter_ids`, `input_schema_id`, `assertion_ids`, `fixture_case_ids`, `standard_refs` y `limitations`.

El catálogo de requisitos de origen puede mantener estado «especificado». El agente implementador debe generar un manifiesto distinto con evidencia real de construcción y pruebas. No cambiar todos los estados a «implementado» por haber creado un archivo Python o un ID de herramienta.

Pruebas de aceptación adicionales:

| ID | Comprobación |
| --- | --- |
| Y01 | C01 a C27 tienen verificación técnica o metadatos automatizables y revisión humana diferenciadas, sin omisiones silenciosas. |
| Y02 | Los cuatro perfiles web, API, mobile y desktop tienen capacidades y pruebas de detector implementadas. |
| Y03 | Cada superficie del proyecto se relaciona con M, evidencia y referencias OWASP, conservando localizador de origen. |
| Y04 | Una prueba de API no se contabiliza como prueba de almacenamiento, permiso o exposición nativa móvil/escritorio. |
| Y05 | Una regla obligatoria sin ejecutor/adaptador probado impide declarar completa la implementación, aunque reporte `unsupported`. |
| Y06 | Falta de acceso al objetivo real se diferencia de falta de implementación del producto. |
| Y07 | C25/C26/C27 y los demás controles condicionales mantienen soporte, aunque no apliquen al caso de prueba inicial. |
| Y08 | Los IDs exactos del proyecto se preservan y las referencias de familia no se presentan como requisitos atómicos verificados. |
| Y09 | Los 112 puntos de ficha conservan sus aserciones y subcriterios humanos al distribuirse entre plataformas. |
| Y10 | El resultado conserva la cadena obligación/control → característica seleccionada → regla → observación → evidencia → referencia normativa. |

## 39. Relación con la auditoría previa

La auditoría del SPEC 2.1 identificó vacíos técnicos reales en contratos, reglas, adaptadores y evidencia. Esos vacíos deben cerrarse por ingeniería sin reducir la cobertura funcional que ya fijó el proyecto. Su propuesta de elegir un primer subconjunto de plataformas no sustituye la instrucción actual del usuario: los cuatro perfiles son obligatorios.

Esta revisión fija y hace comprobable la cobertura requerida. No afirma que los adaptadores ya estén programados ni que todos los contratos técnicos pendientes de la auditoría hayan quedado implementados. Ningún archivo de especificación sustituye la prueba del MCP que se construya.

## 40. Matriz legal de cobertura obligatoria

Esta matriz sintetiza las comprobaciones técnicas del mapa del proyecto. Su inclusión exige implementar la evaluación técnica pertinente, sin sustituir el juicio humano indicado.

| Control | Checks | Parte técnica obligatoria | Parte humana |
| --- | --- | --- | --- |
| C01 | M01, M08 | Flujos/campos/destinos observados comparados con inventario, clasificación y finalidad aportados. | Clasificación contextual y alcance jurídico. |
| C02 | M05, M08 | Permisos de finalidad y respuesta sin efectos ante finalidad desconocida, desactivada o no aprobada. | Validez del fundamento y compatibilidad. |
| C03 | M05, M08, M09 | Retiro, propagación, duplicados, desorden y nuevo consentimiento comprobados en usos dependientes. | Validez y condiciones del consentimiento. |
| C04 | M01, M08 | Aviso/versiones/puntos de captura/destinos observados tienen correspondencia y enlaces accesibles. | Suficiencia, claridad y transparencia sustantiva. |
| C05 | M01, M02, M05, M08 | Campos efectivos y defaults comparados con contratos, incluidos persistencia, salidas y SDK. | Necesidad y proporcionalidad de campos y opciones. |
| C06 | M06, M09 | Retención contra regla, restricciones/supresión por copia y ausencia de reactivación al restaurar. | Plazo legal, excepción y anonimización suficiente. |
| C07 | M07, M09 | Rectificación propagada, sin reposición de valor viejo por eventos o réplicas atrasadas. | Procedencia y alcance de la rectificación. |
| C08 | M05, M07 | Ingreso original, identidad/decisión referenciada, datos y entrega segura comprobados en casos sintéticos. | Proporcionalidad de identidad, representación y respuesta. |
| C09 | M05, M07, M09 | Bloqueo/oposición/supresión respetados por API, worker, batch, exportación y analítica examinados. | Causales, excepciones y alcance de la restricción. |
| C10 | M05, M07 | Exportación estructurada, autenticada y sin terceros comparada con inventario y contrato aportados. | Aplicabilidad, alcance y viabilidad de transmisión directa. |
| C11 | M02, M04, M05, M11 | Acceso por actor/objeto/campo/tenant/finalidad, credenciales, sesión y privilegios sometidos a pruebas. | Justificación del mínimo privilegio y excepciones. |
| C12 | M01, M02, M03, M04, M05, M06, M11, M12 | Medidas seleccionadas, ejecución/retest, versiones y evidencia de eficacia examinadas. | Adecuación al riesgo y suficiencia global. |
| C13 | M02, M06, M11, M12 | Señal/recepción, cronología, integridad, contexto y evidencia del incidente/ejercicio contrastados. | Necesidad, causal, destinatarios y decisión de comunicar. |
| C14 | M05, M08, M10 | Destinatario/finalidad/campos y denegación preventiva ante cesión no aprobada comparados con referencias. | Validez del instrumento, cesión y base jurídica. |
| C15 | M01, M09, M10, M11 | Flujos, permisos, instrucciones técnicas, salida, revocación y estados de copias de encargados examinados. | Validez de contrato/instrucciones y certeza externa. |
| C16 | M08, M12 | EIPD aportada corresponde a alcance/revisión y condición previa faltante es detectada/ensayada. | Procedencia y suficiencia de EIPD. |
| C17 | M01, M02, M05, M08, M10 | Restricciones y exposición de categorías especiales declaradas se prueban sobre datos explícitos/inferidos del perfil. | Clasificación jurídica, fundamento y excepción. |
| C18 | M02, M05, M06, M08, M09, M10 | Acceso, uso/finalidad, conservación y exposición de datos de salud según perfil aportado. | Restricciones sectoriales y condiciones excepcionales. |
| C19 | M01, M02, M05, M09, M11 | Plantillas biométricas sintéticas protegidas, no expuestas a logs y con eliminación/restricción observable. | Fundamento, necesidad, aviso y condiciones jurídicas. |
| C20 | M05, M07, M08, M12 | Reglas de edad/representación aportadas verificadas antes/en/después de límites y en accesos/entregas. | Límites, representación y excepciones jurídicamente válidos. |
| C21 | M05, M08, M10 | Datos/finalidad de investigación segregados, reutilización sintética para marketing sin decisión denegada. | Aplicabilidad y licitud de investigación/estadística/interés público. |
| C22 | M01, M02, M05, M08, M10 | Permisos, precisión, frecuencia, segundo plano, SDK y rechazo comparados con perfil de ubicación. | Necesidad, proporcionalidad y fundamento de geolocalización. |
| C23 | M01, M05, M07, M12 | Versión de modelo/regla y explicación asociadas, recepción de revisión humana y expediente protegido. | Garantías sustantivas y autoridad real de intervención. |
| C24 | M01, M08, M10 | Destino/región/soporte/subencargado y bloqueo previo contrastados, desconocidos pendientes explícitos. | Existencia de transferencia y mecanismo jurídico válido. |
| C25 | M05, M07, M08, M09 | Elegibilidad, plazo y actualización de datos económicos se comparan con reglas aportadas y casos límite. | Régimen aplicable, causal y condiciones jurídicas. |
| C26 | M05, M08, M12 | Consultas por función/finalidad y límites del perfil público se prueban contra reglas de competencia aportadas. | Competencia legal, finalidad pública y régimen especial. |
| C27 | M01, M08, M12 | Inventario, riesgos/protocolos y evidencia técnica se vinculan y se señalan referencias/antecedentes ausentes. | Adopción del modelo, gestión organizativa y certificación. |

## 41. Matriz de superficies por plataforma

### web

| Superficie | Qué comprobar | Checks | Referencias del proyecto |
| --- | --- | --- | --- |
| WEB01 Formularios/DTO y defaults | Campos capturados, persistidos y devueltos/defaults no exceden contrato por finalidad. | M01, M05, M08 | ASVS5:V4,V8,V14 |
| WEB02 Autorización de usuario/recurso/campo/tenant | Casos ajenos y atributos manipulados no obtienen datos ni producen efectos indebidos. | M05 | ASVS5:8.2.2,8.2.3,8.3.1 |
| WEB03 Logs/tracing/errores | Marcadores no llegan a sinks no autorizados y errores no exponen datos. | M02 | ASVS5:V16,V14 |
| WEB04 Exportación y administración | Exportaciones/admin respetan permisos, finalidad, bloqueo y ausencia de terceros. | M05, M07, M09 | ASVS5:V8,V14 |
| WEB05 Workers y tareas diferidas | Revocación/restricción/finalidad vigente se revalida antes de efecto externo. | M05, M08, M09 | ASVS5:V8,V14,V15 |
| WEB06 Caché y CDN | Datos restringidos no se sirven desde caché/CDN y las copias tienen estado observable. | M02, M05, M09 | ASVS5:V13,V14 |
| WEB07 Transporte TLS | Certificado y transporte satisfacen baseline del perfil examinado. | M11 | ASVS5:V12 |
| WEB08 SDK y analítica | Campos y destinos de telemetría concuerdan con contratos/aprobaciones aportados. | M01, M02, M10 | ASVS5:V14,V15 |
| WEB09 Configuración/código/dependencias/secretos | Configuración y análisis soportados detectan secretos y criterios técnicos seleccionados. | M01, M03, M04, M11 | ASVS5:V6,V11,V13,V15 |
| WEB10 Avisos y captura | Enlaces y versión de aviso corresponden a puntos de captura y cambios de datos. | M01, M08 | ASVS5:V14 |

### api

| Superficie | Qué comprobar | Checks | Referencias del proyecto |
| --- | --- | --- | --- |
| API01 Contrato de entrada/salida | Campos extra rechazados/descartados y datos retornados limitados por contrato. | M01, M05 | ASVS5:V4,V8,V14 |
| API02 Objeto/campo/tenant/rol | Permisos aplicados en servidor a cada recurso y efecto observado. | M05 | ASVS5:8.2.2,8.2.3,8.3.1 |
| API03 Finalidad y consentimiento/bloqueo | Finalidad no aprobada y usos retirados/restringidos no se ejecutan. | M05, M08, M09 | ASVS5:V8,V14 |
| API04 Endpoints administrativos/batch/exportadores | Rutas masivas y de soporte conservan restricciones y no exponen terceros. | M05, M07, M09 | ASVS5:V4,V8,V14 |
| API05 Observabilidad y cola fallida | Eventos/errores/cuerpos no filtran datos a sinks prohibidos. | M02 | ASVS5:V16,V14 |
| API06 Autenticación/credenciales/secretos | Formato de contraseña si corresponde, sesiones/revocación y secretos examinados según perfil. | M04, M05, M11 | ASVS5:V6,V11,V13 |
| API07 TLS y conexiones externas | Destino y certificado se validan frente a configuración aprobada. | M10, M11 | ASVS5:V12 |
| API08 Almacenes/copias/integraciones | Estados de datos, restauración e integración no contradicen decisiones aportadas. | M06, M09, M10 | ASVS5:V14,V15 |

### mobile

| Superficie | Qué comprobar | Checks | Referencias del proyecto |
| --- | --- | --- | --- |
| MOB01 Sandbox y almacenamiento local | Datos sintéticos locales quedan dentro de almacenamiento/permisos y ciclo de uso aprobados. | M02, M05, M09, M11 | MASVS2.1:STORAGE,PRIVACY |
| MOB02 Keystore y claves | Claves y permisos coinciden con perfil, sin secretos extraíbles por vías examinadas. | M11 | MASVS2.1:CRYPTO,STORAGE |
| MOB03 Permisos OS y propósito | Permisos/precisión/frecuencia coinciden con propósito y rechazo no activa captura alternativa. | M01, M05, M08, M10 | MASVS2.1:PLATFORM,PRIVACY |
| MOB04 Logs y crash | Logs/crash examinados no contienen marcadores o secretos fuera de política. | M02 | MASVS2.1:STORAGE,PRIVACY |
| MOB05 Clipboard | Datos no se copian o conservan en clipboard contra el perfil aprobado. | M02, M09 | MASVS2.1:PLATFORM,PRIVACY |
| MOB06 Screenshots y notificaciones | Contenido observable no revela campos prohibidos en escenarios aprobados. | M02, M05 | MASVS2.1:PLATFORM,PRIVACY |
| MOB07 Backup del dispositivo | Copias del cliente y restauración respetan exclusiones/restricciones examinadas. | M06, M09 | MASVS2.1:STORAGE,PRIVACY |
| MOB08 SDK y terceros | Tráfico/campos/permisos de SDK coinciden con destinos y necesidad aportados. | M01, M02, M10 | MASVS2.1:CODE,NETWORK,PRIVACY |
| MOB09 Deep links y WebViews | Rutas de entrada/cliente y destinos no eluden permisos ni exponen datos del escenario. | M05, M10, M11 | MASVS2.1:PLATFORM,AUTH,NETWORK |
| MOB10 Autenticación/logout/sincronización | Estado después de logout/retiro/bloqueo gobierna accesos y sincronización de datos. | M04, M05, M08, M09 | MASVS2.1:AUTH,STORAGE,PRIVACY |
| MOB11 Red y certificados | Canal y destino respetan baseline y certificado inválido no se acepta. | M10, M11 | MASVS2.1:NETWORK,CRYPTO |
| MOB12 Privacidad y revisión de código | Criterios seleccionados de minimización, identificación, transparencia/control y exposición se verifican con límites explícitos. | M01, M02, M03, M05, M08, M11 | MASVS2.1:PRIVACY-1,PRIVACY-2,PRIVACY-3,PRIVACY-4,CODE |

### desktop

| Superficie | Qué comprobar | Checks | Referencias del proyecto |
| --- | --- | --- | --- |
| DSK01 Archivos/SQLite/cachés locales | Datos locales coinciden con permisos, minimización y restricciones del perfil. | M02, M05, M09, M11 | TCASVS5.0.2:V3 |
| DSK02 Crash dumps y logs | Artefactos de diagnóstico no filtran marcadores o secretos fuera del alcance permitido. | M02 | TCASVS5.0.2:V3,V4 |
| DSK03 Clipboard y capturas | Datos expuestos por esas vías se contrastan con el perfil y permiso observable. | M02, M05 | TCASVS5.0.2:V3,V4 |
| DSK04 Backups del cliente | Copias/restauración local no reactivan usos restringidos y su estado es verificable. | M06, M09 | TCASVS5.0.2:V3 |
| DSK05 IPC y permisos del OS | Canales locales y permisos no permiten acceso/operación ajenos según casos de prueba. | M05, M11 | TCASVS5.0.2:V1,V4 |
| DSK06 Secretos en paquete/binario/configuración | Artefactos examinados no incluyen credenciales/secretos prohibidos y respetan baseline. | M04, M11 | TCASVS5.0.2:V2,V4,V5 |
| DSK07 Actualización/build/deployment | Evidencia/configuración del actualizador y artefacto coincide con criterios seleccionados del perfil. | M01, M11, M12 | TCASVS5.0.2:V2 |
| DSK08 TLS y red | Destino y certificado no se omiten o aceptan indebidamente por el cliente. | M10, M11 | TCASVS5.0.2:V5,V6 |
| DSK09 Manipulación local de rol/ID | Cambiar estado local no concede permiso en servidor o recurso protegido. | M05 | TCASVS5.0.2:V1,V3,V4 |
| DSK10 Logout y sincronización tras revocación | Sesión/caché/cola locales respetan retiro/bloqueo al reconectar y no restauran permisos antiguos. | M05, M08, M09 | TCASVS5.0.2:V1,V3,V6 |


## Anexo. Referencias C01 a C27 para el catálogo del verificador

Estas filas son referencias y características a contrastar, tomadas de la propuesta. No son una lista de módulos de negocio que el agente deba desarrollar. Aplican según alcance y decisión aportada. Las referencias jurídicas se cotejan con el texto oficial correspondiente.

| ID | Materia según la memoria | Característica/evidencia que se contrasta |
| --- | --- | --- |
| C01 | Alcance, datos, roles y principios, arts. 1, 1 bis, 2, 3 | Flujos, campos, datos inferidos, titulares, fines, roles, sistemas, entornos y destinos inventariados, cambio no registrado genera hallazgo. |
| C02 | Licitud y finalidad, arts. 3, 12 a 14 | Cada operación enlaza finalidad y fundamento aprobado, purpose desconocido, vencido o secundario sin aprobación se bloquea. |
| C03 | Consentimiento/ revocación, arts. 12, 16 | Evento versionado y granular, revocación corta tratamientos sustentados en consentimiento y se propaga sin reactivación por evento antiguo. |
| C04 | Transparencia, arts. 3(g), 14 ter | Aviso accesible y versionado coincide con datos, fines, destinatarios y tratamientos, enlaces y versión comprobables. |
| C05 | Minimización y privacidad por diseño/ defecto, arts. 3(c), 14 quáter | DTO/ esquema/ respuesta incluyen sólo campos justificados, opciones opcionales desactivadas según diseño aprobado. |
| C06 | Conservación, supresión, anonimización, arts. 3(c), 7, 14(d), 2(k)-(l) | Retención por finalidad, eliminación/ restricción en stores, restore no revive usos prohibidos. Hash/ seudónimo no se marca anónimo. |
| C07 | Calidad y rectificación, arts. 3(d), 6, 11 | Rectificación propagada, réplica atrasada o evento antiguo no repone valor incorrecto. |
| C08 | Acceso y derechos, arts. 4 a 5, 10 a 11 | Flujo registra ingreso original, identidad proporcional, datos/ categorías, plazos, respuesta y entrega segura. |
| C09 | Supresión, oposición y bloqueo, arts. 7, 8, 8 ter, 11 | Restricción evaluada por API, worker, batch, exportación y analítica, acción prohibida se deniega. |
| C10 | Portabilidad, art. 9 | Si aplica, exportación estructurada e interoperable, autenticada, completa y sin datos ajenos, transmisión directa cuando sea técnicamente posible. |
| C11 | Confidencialidad y acceso, arts. 3(h), 14 bis, 15 bis | Autorización servidor por sujeto/ objeto/ campo/ tenant/ finalidad, mínimo privilegio, accesos de soporte trazables. |
| C12 | Seguridad y eficacia, arts. 14 quinquies, 14 septies | Medidas según riesgo, evaluación regular de eficacia, hallazgos y corrección con evidencia. |
| C13 | Vulneraciones e informes, arts. 14 sexies, 15 bis | Detección, contención, cronología, datos/ titulares aproximados y evidencia disponibles, responsables deciden reporte/ destinatarios. |
| C14 | Cesión entre responsables, art. 15 | Destino/ finalidad no aprobados se bloquean o escalan, instrumento y base previos se revisan. |
| C15 | Encargados/ subencargados, art. 15 bis | Proveedor, instrucciones, scopes, accesos, ubicación, salida y borrado contrastados con contrato y configuración real. |
| C16 | EIPD, art. 15 ter | Gate impide iniciar operación si la evaluación previa exigible falta, personas deciden procedencia y suficiencia. |
| C17 | Datos sensibles, arts. 2(g), 16 | Clasificación y restricciones alcanzan datos explícitos e inferidos, fundamento/ excepción se aprueba por persona. |
| C18 | Salud/ perfil biológico, art. 16 bis | Acceso, finalidad, urgencia, conservación y publicación aplican restricciones revisadas sectorialmente. |
| C19 | Biometría, art. 16 ter y remisiones | Plantillas protegidas/ minimizadas, no filtradas a logs y eliminables, fundamento y aviso comprobados. |
| C20 | Niños, niñas y adolescentes, art. 16 quáter | Reglas de edad/ representación ensayables, fronteras y excepciones definidas por revisión legal. |
| C21 | Investigación/ estadística/ interés público, art. 16 quinquies | Datos/ finalidad segregados, reutilización para marketing bloqueada sin decisión nueva. |
| C22 | Geolocalización, art. 16 sexies | Permiso, precisión, frecuencia, segundo plano, finalidad y SDK bajo mínimo aprobado. |
| C23 | Perfiles/ decisiones automatizadas, arts. 5(f), 8 bis, 14 ter(l) | Versión/ modelo/ lógica recuperables, revisión humana accesible por persona con autoridad. |
| C24 | Transferencia internacional, arts. 27 a 29, 14 ter(h) | Destino o egress internacional no aprobado bloqueado/ alertado, si se activa, mecanismo y garantías se verifican antes. |
| C25 | Datos de obligaciones económicas, arts. 17 a 19 | Reglas de elegibilidad, plazos y actualización verificables si existe ese tratamiento. |
| C26 | Sector público/ regímenes especiales, arts. 20 a 26, 54 a 56 | Si aplica, competencia/ finalidad/ regla pública y consultas por función evaluadas en perfil separado. |
| C27 | Prevención, arts. 48 a 53 y DS 662 | Evidencia técnica soporta inventario, protocolos y riesgos, programa, delegado, reportes y certificación tienen gestión organizativa. |

Fuente técnica principal: sección «MCP: especificación de verificaciones» de `propuesta_07.tex`, SHA-256 `be2fdc4bfb4231985c7efe43d2658caff1d355fb14898f1cd43167781bdcd102`.
