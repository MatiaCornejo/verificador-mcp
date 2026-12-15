> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](validacion/CAMPANA_LINUX.md).

# Flujo de trabajo · Resultados y evidencia de los siete P0

13 de diciembre de 2026. Copia alternativa de Contexto. Consultar [pruebas](flujo-PRUEBAS.md), [escenarios](validacion/CONSOLIDADO.md) y [regresiones específicas](../tests/unit/test_integridad.py). Los identificadores G01 a G07 de esta entrega se refieren a las siete primeras filas de Brechas_Contexto.md. La numeración de auditorías anteriores puede diferir.

## Decisión de uso

Apto para diagnóstico técnico supervisado sobre muestras autorizadas. Mantener la aprobación de entregas en manos de una persona. Flujo de trabajo puede producir más resultados inconclusos que Contexto con las mismas entradas. Conservar la versión del verificador junto al reporte y recalcular las líneas de base. Los informes antiguos carecen de algunos campos y deben tratarse como históricos.

## Flujo de decisión

1. Cargar el perfil TOML local. Validar objetivo, entorno, referencia, alcance y permisos antes de las sondas. El operador controla estas entradas.
2. Calcular la huella del repositorio, leer las envolturas y registrar los bytes de evidencia. Ejecutar únicamente las sondas habilitadas.
3. Clasificar los casos y agregar el resultado. Una denegación sin control positivo comparable queda inconclusa. Los defectos positivos siguen siendo fallos aunque falte evidencia para aprobar.
4. Separar technical_result del indicador evidence_sufficient. Este último es conservador. Puede quedar en false por revisión humana pendiente, falta de huellas, selección parcial o resultado técnico adverso. acceptance_blockers explica los motivos. Un fallo puede estar bien demostrado aunque no exista evidencia para aprobar.
5. Reagrupar las copias de casos en controles, fichas y superficies. Las asociaciones siguen propuestas, por lo que se mantiene MAPPING_PENDING_REVIEW y evidence_sufficient=false en estas vistas. Un consumidor debe exigir un resultado favorable, evidencia suficiente y revisión aplicable resuelta. Si faltan estos campos, bloquear la aceptación automática.
6. Sanear antes de entregar las salidas. Conservar las limitaciones, los casos inconclusos y la revisión pendiente. La conclusión jurídica sigue en not_determined.

## G01 · Autorización M05

En la referencia del operador, declarar los códigos aceptados bajo M05.deny_codes. Cada acción contiene un código por clase de denegación. El comparador admite 401, 403 o 404 únicamente cuando coincide con la referencia y se verificaron los efectos. En una sonda HTTP la acción se deriva del último método, el recurso de la ruta y el actor del sujeto empleado. El perfil debe controlar el destino.

Ejemplo mínimo de referencia parcial y dos observaciones. Se ilustra un solo predicado de aislamiento. El resto de reglas del módulo necesita sus propios casos.

~~~json
{
  "M05": {"deny_codes": {"read": {"cross_subject": 403}}}
}
~~~

~~~json
{
  "envelope": "evidence-cases/1",
  "check_id": "M05",
  "artifact_revision": "release-12",
  "scope_id": "scope1",
  "origin": "provided_report",
  "cases": [
    {"case_id":"n","kind":"cross_subject","surface":"api","actor":"A","subject_a":"A","subject_b":"B",
     "action":"read","resource":"order-1","positive_id":"p","status_code":403,
     "effects":{"db_writes":0,"queue_messages":0,"external_calls":0,"exports":0}},
    {"case_id":"p","kind":"positive_control","surface":"api","actor":"B","action":"read",
     "resource":"order-1","status_code":200,"own_data_returned":true}
  ]
}
~~~

El control debe ser único, devolver 2xx y confirmar datos propios. Deben coincidir operación, recurso, plataforma y destino. En cross_tenant se requieren tenant_a y tenant_b distintos y el control debe identificar tenant igual a tenant_b. La sonda exige positive_id en la declaración del caso negativo y añade el prefijo del caso ejecutado. Se rechaza mezclar controles en vivo con informes externos. Los identificadores live: están reservados. No se autentica la autoría de un fichero aportado. La asociación del actor a su organización sigue dependiendo del perfil y del operador.

## G02 · Permisos de ensayo

Los permisos nuevos son restrictivos por defecto. Conservar las restricciones que ya existían de entorno isolated_test, active_tests_enabled, test_profile_ids, test_profile_checks y allowed_checks. Agregar únicamente los permisos necesarios. El fragmento ilustra las tablas de autorización y no habilita pruebas por sí solo.

~~~toml
[test_profile_checks]
qa = ["M05","M06","M11","M12"]

[http_permissions.qa.demo]
authz-probe = ["GET"]

[tls_permissions]
qa = ["demo.invalid:443"]

[build_permissions]
qa = ["sbom-syft"]

[restore_permissions]
qa = [["procedimiento-sintetico", "muestra-1"]]
~~~

demo debe identificar un único test_targets previamente configurado. Los métodos se intersectan con los del destino y se mantiene allowed_probes. Las lecturas de observadores también requieren GET. TLS exige host y puerto. La restauración compara nombre y argumentos en orden. Los binarios de construcción usan los directorios autorizados. El permiso HTTP es por destino y método, sin lista independiente de rutas. El aislamiento del sistema operativo sigue pendiente de validación externa.

## G03 · Procedencia y huellas

Las listas de credentials.json, provenance.json, decisions.json y migration.json deben envolverse como en este ejemplo.

~~~json
{"scope_id":"scope1","artifact_revision":"release-12","origin":"provided_report","items":[]}
~~~

La lista vacía ilustra el contrato. No demuestra el requisito. En modo compatible las listas simples sirven para diagnóstico, pero bloquean la aprobación. Con require_bound_evidence=true o remediation_enabled=true se rechazan directamente. Los casos evidence-cases/1 necesitan módulo, revisión, alcance e identificadores únicos. Declarar en un fichero que el verificador ejecutó una prueba no acredita ese origen.

En la raíz de la referencia usar artifact_revision, artifact_digest con el formato producido por repo_digest.tree_digest y evidence_digests como objeto que asigna a cada ruta relativa de evidencia leída su SHA-256 hexadecimal sin prefijo. Fijar los valores desde la revisión aprobada, con los mismos bytes y finales de línea. Si se proporciona el mapa y falta una huella o no coincide, se bloquea el resultado favorable y se propaga a las vistas. Si no hay mapa, los resultados técnicos siguen disponibles para diagnóstico y la suficiencia queda en false. La huella local no acredita autoría. El tratamiento de documentos específicos fuera de las envolturas estándar aún depende de sus lectores.

## G04 y G05 · Superficies y cobertura

Configurar el vínculo en el perfil local siguiendo la jerarquía superficie, afirmación, regla, lista de identificadores de caso de origen. El nombre de afirmación es una clave definida por el operador. La plataforma procede de la observación.

~~~toml
[surface_assertions.API02.isolation]
"M05.CROSS_SUBJECT_ACCESS" = ["n"]
~~~

Sin vínculo no se cuentan casos para esa superficie. Si falta uno de los identificadores esperados, la afirmación queda pendiente. El resultado muestra assertions_expected, assertions_executed, assertions_pending y assertion_cases. El denominador refleja las afirmaciones configuradas. Queda pendiente una matriz independiente para acreditar su exhaustividad. El mapeo debe ser revisado antes de reutilizar casos en más de una superficie.

Los controles conservan los casos no ejecutados. Las fichas bloquean un resultado favorable si un subcriterio está not_covered. Siguen faltando las capacidades funcionales de los 21 puntos unsupported y los 22 puntos con not_covered enumerados en el análisis anterior. Se corrigió el modo de informar la falta de cobertura. Las reglas opcionales sin material se listan por separado.

## G06 · M01 y M04

M01 incorpora component_aliases por ruta del esquema y model_bindings por archivo y entidad. Los nombres de campo se comparan completos. Los alias se declaran explícitamente para evitar acreditar campos de otro componente.

~~~json
{
  "M01": {
    "component_aliases": {"openapi.json":"api"},
    "model_bindings": {
      "api/models.py#Signup": {"component":"api","operation":"POST /signup","direction":"in","fields":{"phone_number":"phoneNumber"}}
    }
  }
}
~~~

La inspección SQL cubre tipos simples en CREATE TABLE y ADD COLUMN, además de bajas de columnas. Normaliza int e int4 a integer y bool a boolean. No resuelve todos los dialectos, precisiones ni migraciones ALTER TYPE. La lectura de eventos se limita a llamadas Python .send y .publish con tema y diccionario literales, y la de formularios a HTML estático con campos nombrados. Las construcciones dinámicas y otros lenguajes requieren más lectores.

M04 compara las sales reconocidas de usuarios distintos dentro del grupo sintético. En isolated_test añade un caso not_executed para la autenticación real. M04-V30 sigue abierto hasta demostrar el acceso de ambos usuarios en una aplicación autorizada. Para migraciones, declarar M04.migration_required=true o revisar la señal heurística de código heredado. Aportar en migration.json una envoltura con una fila de enteros before y remaining. El total inicial debe ser positivo y el remanente estar entre cero y el total. Incluso con cero pendientes se exige revisión humana. Un conteo nunca anula el hallazgo de algoritmo heredado. Estos dos ensayos se informan bajo las reglas existentes SALT_REUSE y FAST_HASH.

## G07 · Privacidad de reportes

Se recorren diccionarios y listas y se sustituyen valores de claves sensibles antes de serializar. Se mantiene el análisis de texto de correos, identificadores y patrones conocidos. Las pruebas usan marcadores sintéticos en JSON anidado, mensajes, artefactos y lectura de informes. No se garantiza detección de todo formato libre, binarios, secretos sin etiqueta ni nombres de clave arbitrarios. Para evaluar datos reales se requiere una política adicional de minimización y revisión.

## Continuidad

Revisar primero M04-V30 con un entorno sintético autorizado y contratos de autenticación. Después completar la matriz por superficie y validar contra un proyecto representativo. Conservar el fallo visible de creación de enlaces simbólicos en el entorno Windows hasta reproducir la prueba con los permisos disponibles. Revalidar Linux, Docker y distribución limpia antes de liberar. Las guías históricas de Remediación y Contexto y el manifiesto de construcción anterior no acreditan Flujo de trabajo. Para volver a la versión previa utilizar la carpeta Contexto intacta con su perfil original.

