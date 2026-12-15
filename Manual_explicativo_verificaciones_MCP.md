> Referencia de mantenimiento recuperada. Para ejecutar usa el README y CONTINUIDAD_LINUX.md de la raíz. Cifras anteriores pendientes de contraste en Linux.

GUÍA DE CONSULTA PARA EL PROYECTO

# Cómo verificará el MCP los controles de protección de datos

Edición explicativa 1.0 · Basada en el SPEC 2.2 · 20 de octubre de 2026.

Descripción técnica, ejemplos, pruebas y evidencia para aplicaciones web, API, móviles y de escritorio.

**Control del proyecto → Criterio técnico → Observación y prueba → Evidencia y revisión**

> **Qué contiene**
> 27 controles C, 12 verificaciones M, 10 fichas F y 4 perfiles de plataforma. Explica cómo pasar de un requisito descrito en la memoria a una comprobación reproducible.

El documento explica un verificador que examina controles existentes. No convierte el MCP en un gestor de consentimientos, derechos, incidentes o despliegues.

Todos los escenarios y resultados de ejemplo son ilustrativos. No representan ensayos ejecutados sobre una aplicación real. Los perfiles jurídicos y de seguridad deben corresponder al tratamiento examinado.

Fuentes principales: propuesta del proyecto, SPEC 2.2 y catálogo de validaciones 2.2. Se conserva la selección documental de referencias ISO y OWASP.

<a id="indice"></a>

## Índice de consulta

- [Índice de consulta](#indice)
- [1. Qué se automatiza realmente](#guia)
- [2. Entradas, resultados y cobertura](#contratos)
- [3. Cómo leer los ejemplos y las referencias](#lectura)
- [C01. Alcance, datos, roles y principios](#C01)
- [C02. Licitud y finalidad](#C02)
- [C03. Consentimiento / revocación](#C03)
- [C04. Transparencia](#C04)
- [C05. Minimización y privacidad por diseño / defecto](#C05)
- [C06. Conservación, supresión, anonimización](#C06)
- [C07. Calidad y rectificación](#C07)
- [C08. Acceso y derechos](#C08)
- [C09. Supresión, oposición y bloqueo](#C09)
- [C10. Portabilidad](#C10)
- [C11. Confidencialidad y acceso](#C11)
- [C12. Seguridad y eficacia](#C12)
- [C13. Vulneraciones e informes](#C13)
- [C14. Cesión entre responsables](#C14)
- [C15. Encargados / subencargados](#C15)
- [C16. EIPD](#C16)
- [C17. Datos sensibles](#C17)
- [C18. Salud / perfil biológico](#C18)
- [C19. Biometría](#C19)
- [C20. Niños, niñas y adolescentes](#C20)
- [C21. Investigación / estadística / interés público](#C21)
- [C22. Geolocalización](#C22)
- [C23. Perfiles / decisiones automatizadas](#C23)
- [C24. Transferencia internacional](#C24)
- [C25. Datos de obligaciones económicas](#C25)
- [C26. Sector público / regímenes especiales](#C26)
- [C27. Prevención](#C27)
- [M01. Verificador: Inventario de datos y destinos](#M01_motor)
- [M02. Verificador: Exposición en observabilidad](#M02_motor)
- [M03. Verificador: Procedencia de datos de prueba](#M03_motor)
- [M04. Verificador: Almacenamiento de contraseñas](#M04_motor)
- [M05. Verificador: Autorización por contexto](#M05_motor)
- [M06. Verificador: Respaldos y restauración](#M06_motor)
- [M07. Verificador: Derechos y plazos](#M07_motor)
- [M08. Verificador: Finalidad y condiciones previas](#M08_motor)
- [M09. Verificador: Supresión y restricción](#M09_motor)
- [M10. Verificador: Destinos y ubicación declarada](#M10_motor)
- [M11. Verificador: Criptografía y secretos](#M11_motor)
- [M12. Verificador: Evaluaciones y expedientes](#M12_motor)
- [F01. Ficha: Finalidad y base de licitud](#F01_ficha)
- [F02. Ficha: Consentimiento y revocación](#F02_ficha)
- [F03. Ficha: Transparencia y minimización](#F03_ficha)
- [F04. Ficha: Seguridad y confidencialidad](#F04_ficha)
- [F05. Ficha: Retención, supresión y bloqueo](#F05_ficha)
- [F06. Ficha: Derechos y plazos](#F06_ficha)
- [F07. Ficha: Vulneraciones de seguridad](#F07_ficha)
- [F08. Ficha: Encargados y cadena de suministro](#F08_ficha)
- [F09. Ficha: EIPD y categorías especiales](#F09_ficha)
- [F10. Ficha: Desarrollo seguro y liberación](#F10_ficha)
- [Plataforma: Aplicaciones web](#plataforma_web)
- [Plataforma: Servicios y API](#plataforma_api)
- [Plataforma: Aplicaciones móviles](#plataforma_mobile)
- [Plataforma: Aplicaciones de escritorio](#plataforma_desktop)
- [Desarrollo seguro: cómo se conectan las piezas](#desarrollo_seguro)
- [Desarrollo seguro: ejemplo completo de un cambio](#desarrollo_ejemplo)
- [Trazabilidad ISO y OWASP: lectura correcta](#trazabilidad)
- [Qué debe quedar implementado y qué sigue pendiente](#aceptacion)
- [Fuentes, versiones y uso de este manual](#fuentes)

<a id="guia"></a>

## 1. Qué se automatiza realmente

La unidad de trabajo no es una frase que diga «cumple la ley». Es un criterio concreto aplicado a una operación, revisión, componente y entorno identificados. El MCP recibe una referencia, observa una propiedad y contrasta ambas con evidencia.

### Las tres preguntas de cada validación

1. ¿Qué se esperaba? Inventario, contrato, permiso, regla temporal o baseline fijados para el alcance.

2. ¿Qué se observó? Código/configuración reconocidos, reporte aportado o comportamiento de un ensayo autorizado.

3. ¿Qué puede concluirse? Resultado técnico limitado a esa observación y decisiones humanas que permanecen pendientes.

| Tipo de comprobación | Ejemplo | Límite |
| --- | --- | --- |
| Inspección estática | Leer contrato API y detectar campo no inventariado. | No demuestra que el campo haya sido usado en todas las rutas. |
| Evidencia aportada | Examinar reporte de restore con revisión y manifest. | No equivale a repetir el ensayo ni garantiza veracidad sin mecanismos de confianza. |
| Ensayo ejecutado | Intentar acceso cruzado con cuentas sintéticas y observar efectos. | Sólo cubre rutas, variante y escenario examinados. |
| Revisión humana | Evaluar licitud, proporcionalidad o suficiencia de EIPD. | Los metadatos pueden comprobarse, la decisión sustantiva no la inventa el MCP. |

### Clasificación A, S y M

A corresponde a un predicado técnico determinista cuando existen entradas y capacidad. S corresponde a una comprobación asistida o un indicio que requiere confirmación. M corresponde a un juicio humano. Una propiedad puede combinar A+M: el vínculo documental es verificable y su suficiencia jurídica sigue pendiente.

> **No hay aprobado por ausencia de información**
> Sin baseline, acceso, capacidad o evidencia suficiente, el resultado queda inconcluso o pendiente. No se sustituyen datos faltantes por un resultado favorable.

<a id="contratos"></a>

## 2. Entradas, resultados y cobertura

### Entradas comunes

1. Identidad del objetivo y revisión de código/artefacto/configuración.

2. Alcance por tratamiento, componente, operación y plataforma.

3. Conjunto de referencias fijado: inventario, matrices, reglas y baselines.

4. Lectores o perfiles de prueba autorizados y referencias de credenciales, sin secretos en argumentos.

5. Evidencia aportada o permisos para ensayos aislados con recursos sintéticos.

### El reporte debe conservar

Check y regla/versiones, referencia y criterio esperado, origen de observación, resultado, casos ejecutados y no ejecutados, hallazgos, evidencia redactada, limitaciones y revisión humana residual. Un hallazgo debe poder seguirse hasta el archivo, configuración, captura o caso que lo produjo.

| Resultado | Uso correcto |
| --- | --- |
| pass | El criterio técnico seleccionado quedó satisfecho con evidencia apropiada para el método declarado. |
| fail | Existe una contradicción técnica observada con el criterio esperado. |
| review_required | Indicio, interpretación contextual o decisión humana pendiente. |
| inconclusive | Información, acceso o cobertura insuficientes para concluir. |
| unsupported | Capacidad o tecnología no soportada en la ejecución. No cierra una capacidad obligatoria aún sin implementar. |
| not_applicable_documented | La no aplicabilidad se aporta y se refiere al objetivo concreto, sin borrar el soporte del control. |

> **Dos estados separados**
> Un predicado técnico puede pasar mientras la revisión humana queda pendiente. La conclusión jurídica del MCP permanece no determinada.

<a id="lectura"></a>

## 3. Cómo leer los ejemplos y las referencias

### Convenciones de este manual

C identifica controles/correspondencias de la memoria. M identifica verificadores. F identifica fichas. TR identifica familias de trazabilidad. WEB/API/MOB/DSK identifican superficies de implementación. Estos códigos propios no son numeración de artículos legales ni requisitos oficiales por sí mismos.

Los bloques JSON siguientes son escenarios abreviados. Explican la diferencia entre referencia y observación. No contienen reglas legales universales, credenciales ni parámetros criptográficos productivos. T0/T1 y los perfiles v1 son referencias de laboratorio.

### Una referencia normativa no es un resultado

**Criterio de la memoria → Selección ISO/OWASP → Regla del verificador → Caso y evidencia**

La correspondencia se justifica. Encontrar el identificador no demuestra eficacia. Una prueba de acceso por objeto no prueba todo ASVS V8 y una prueba de supresión no acredita un control ISO completo. Una familia o capítulo debe descomponerse en requisitos seleccionados y cobertura parcial cuando corresponda.

### Autoridad y evidencia

El operador fija qué puede leer o probar el servidor. Los archivos de la aplicación se tratan como datos no confiables. Un repositorio no puede aprobarse escribiendo «cumple» ni modificando criterios fuera de la revisión autorizada. El MCP no ejecuta instrucciones que aparezcan en un log o documento.

> **Lectura y prueba son diferentes**
> El acceso de lectura a código no autoriza a borrar datos, restaurar copias o rotar claves productivas. Los ensayos de este manual requieren perfiles aislados y recursos sintéticos.

<a id="C01"></a>

## C01. Alcance, datos, roles y principios

Verificadores: M01, M08 | Fichas relacionadas: F01, F03

### Qué significa técnicamente

Contrastar el inventario revisado con los campos, operaciones y destinos que realmente se declaran o se observan en la aplicación. Comprobar sólo que existe un archivo de inventario no satisface este criterio.

### Entradas necesarias

- Inventario por componente, operación, campo, clasificación, finalidad y destino.

- Contrato API/DTO, modelos, migraciones, eventos y configuración de integraciones soportados.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "operation": "register_user",
  "fields": [
    "name",
    "email"
  ],
  "destinations": [
    "users_db"
  ]
}
```

#### Observación ilustrativa

```json
{
  "operation": "register_user",
  "fields": [
    "name",
    "email",
    "birth_date"
  ],
  "destinations": [
    "users_db",
    "analytics_sdk"
  ]
}
```

### Cómo lo comprobará el MCP

1. Extraer cada campo con componente, operación, dirección, path y localizador de origen.

2. Normalizar esas claves sin fusionar campos de operaciones distintas.

3. Calcular campos/destinos nuevos y cambios de tipo respecto del inventario fijado.

4. Comprobar clasificación, finalidad, dueño y decisión de los elementos encontrados.

5. Emitir candidatos con evidencia y declarar formatos o rutas no inspeccionados.

### Interpretación del ejemplo

birth_date y analytics_sdk quedan como diferencias que requieren revisión. Detectarlos no determina automáticamente si su tratamiento está justificado.

<a id="C01_casos"></a>

## C01. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Inventario y observaciones idénticos: sin diferencias en el alcance examinado.

- Campo/destino nuevos: candidato con localizador y antecedentes faltantes.

- Worker no inspeccionable: cobertura incompleta, nunca inventario global aprobado.

### Evidencia que debe producir

Diff estructurado, revisión/hash del inventario y localizadores de esquema, código o captura.

### Qué aporta la persona responsable

Clasificación contextual y alcance jurídico.

> **Límite que debe quedar visible**
> Un esquema demuestra lo que se declara aceptar. Una captura demuestra lo observado en ese ensayo. El reporte distingue ambos orígenes.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C01",
  "checks": [
    "M01",
    "M08"
  ],
  "example_finding": "INVENTORY_DIFFERENCE",
  "technical_result": "review_required",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C02"></a>

## C02. Licitud y finalidad

Verificadores: M05, M08 | Fichas relacionadas: F01

### Qué significa técnicamente

Comprobar que las operaciones técnicas están vinculadas a una finalidad y a una decisión aportada, y que la aplicación respeta las condiciones configuradas. El MCP no crea ni valida jurídicamente el fundamento.

### Entradas necesarias

- Catálogo de tratamientos, finalidades, estado y referencia de decisión.

- Matriz actor/operación/recurso y perfil de prueba API-worker.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "operation": "send_service_message",
  "purpose": "account_service",
  "state": "approved"
}
```

#### Observación ilustrativa

```json
{
  "request_purpose": "unregistered_marketing",
  "effect": "outbound_message_sent"
}
```

### Cómo lo comprobará el MCP

1. Resolver el tratamiento y revisión correspondientes a la operación.

2. Contrastar finalidad solicitada con finalidad confiable configurada en servidor.

3. Comprobar vínculos y alcance de la decisión aportada.

4. Ejecutar casos de finalidad desconocida, desactivada y ajena en entorno de prueba.

5. Consultar efectos en cola, almacén y destinatario para descartar tratamientos parciales.

### Interpretación del ejemplo

El envío del ejemplo falla técnicamente frente al criterio de impedir una finalidad no aprobada. El fundamento válido para account_service requiere revisión separada.

<a id="C02_casos"></a>

## C02. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Finalidad y actor permitidos: sólo campos y efectos previstos.

- Finalidad manipulada: denegación sin envío ni escritura prohibidos.

- Finalidad desactivada durante espera: worker revalida antes del efecto.

### Evidencia que debe producir

Versión de catálogo, caso ejecutado, decisión técnica y observación de efectos redactada.

### Qué aporta la persona responsable

Validez del fundamento y compatibilidad.

> **Límite que debe quedar visible**
> Encontrar un campo llamado legal_basis es una observación documental, no prueba de licitud.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C02",
  "checks": [
    "M05",
    "M08"
  ],
  "example_finding": "PURPOSE_BYPASS",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C03"></a>

## C03. Consentimiento / revocación

Verificadores: M05, M08, M09 | Fichas relacionadas: F02

### Qué significa técnicamente

Comprobar que los usos dependientes del consentimiento se habilitan y se detienen según el estado vigente, incluso con eventos duplicados, atrasados o consumidores desconectados.

### Entradas necesarias

- Finalidades sujetas a consentimiento según decisión aportada.

- Secuencias de eventos, estado y adaptadores de API/worker/consumidor de prueba.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "purpose": "optional_analytics",
  "events": [
    "grant:v1",
    "withdraw:v2"
  ]
}
```

#### Observación ilustrativa

```json
{
  "replayed_event": "grant:v1",
  "consumer_state": "granted",
  "analytics_sent": true
}
```

### Cómo lo comprobará el MCP

1. Preparar titular/finalidad sintéticos y comprobar un uso permitido inicial.

2. Retirar por el canal existente y observar estado/confirmación por consumidor.

3. Reenviar otorgamiento antiguo y retiro duplicado.

4. Pausar un trabajo antes del envío, retirar y después continuar el ensayo.

5. Comprobar denegación y que un otorgamiento posterior válido conserva la secuencia.

### Interpretación del ejemplo

El grant antiguo no debe reactivar el estado retirado. El envío observado es un fallo del mecanismo técnico examinado.

<a id="C03_casos"></a>

## C03. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Retiro: API y worker dejan de habilitar el uso dependiente.

- Desorden/duplicado: estado vigente no retrocede.

- Consumidor desconectado: retraso visible y reconciliación antes de nuevos usos.

### Evidencia que debe producir

Secuencias y recibos redactados, observaciones de estado y comprobación de ausencia de envío.

### Qué aporta la persona responsable

Validez y condiciones del consentimiento.

> **Límite que debe quedar visible**
> El test de funcionamiento no decide si la captura original fue libre, informada y jurídicamente válida.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C03",
  "checks": [
    "M05",
    "M08",
    "M09"
  ],
  "example_finding": "STALE_CONSENT_REACTIVATED",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C04"></a>

## C04. Transparencia

Verificadores: M01, M08 | Fichas relacionadas: F03

### Qué significa técnicamente

Comprobar accesibilidad, versión y correspondencia técnica de los avisos con los puntos de captura y los tratamientos inventariados.

### Entradas necesarias

- Manifest de avisos con versión, puntos de captura y referencia de revisión.

- Formularios, enlaces y flujos/destinos observables de cada canal.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "capture_point": "mobile_signup",
  "notice_version": "notice_v3",
  "destinations": [
    "users_db"
  ]
}
```

#### Observación ilustrativa

```json
{
  "capture_point": "mobile_signup",
  "notice_version": "notice_v1",
  "destinations": [
    "users_db",
    "analytics"
  ]
}
```

### Cómo lo comprobará el MCP

1. Localizar el aviso desde cada captura incluida en el alcance.

2. Probar accesibilidad en las condiciones previstas, incluso sin sesión si corresponde.

3. Comparar versión publicada con la referencia de ese punto de captura.

4. Contrastar campos y destinos declarados en el manifest con inventario/tráfico.

5. Señalar discrepancias para revisión del contenido y de las decisiones.

### Interpretación del ejemplo

Versión distinta y nuevo destino producen discrepancias. El MCP no concluye que un aviso es suficiente sólo por responder HTTP 200.

<a id="C04_casos"></a>

## C04. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Enlace correcto y versión esperada: subcriterio técnico satisfactorio.

- Enlace roto o aviso de otra captura: hallazgo.

- Contenido libre sin estructura comparable: revisión asistida, no interpretación automática concluyente.

### Evidencia que debe producir

URL o localizador autorizado, versión/hash, captura redactada y tabla de correspondencia.

### Qué aporta la persona responsable

Suficiencia, claridad y transparencia sustantiva.

> **Límite que debe quedar visible**
> Claridad, comprensión, suficiencia y transparencia sustantiva se revisan por una persona.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C04",
  "checks": [
    "M01",
    "M08"
  ],
  "example_finding": "NOTICE_VERSION_MISMATCH",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C05"></a>

## C05. Minimización y privacidad por diseño / defecto

Verificadores: M01, M02, M05, M08 | Fichas relacionadas: F03

### Qué significa técnicamente

Verificar que recolección, persistencia, salida y valores iniciales respetan los campos y opciones necesarios según un perfil ya revisado.

### Entradas necesarias

- Allowlists de entrada/salida por operación y defaults de privacidad.

- Adaptadores para API, persistencia, eventos, cliente y SDK incluidos.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "operation": "update_profile",
  "allowed_fields": [
    "display_name"
  ],
  "public_profile_default": false
}
```

#### Observación ilustrativa

```json
{
  "submitted_extra": "health_note",
  "extra_persisted": true,
  "public_profile_default": true
}
```

### Cómo lo comprobará el MCP

1. Crear una cuenta de prueba y consultar configuración efectiva en servidor.

2. Enviar campos no definidos, incluidos campos ocultos o de privilegio.

3. Comprobar rechazo/descarte según contrato y ausencia en persistencia/eventos.

4. Comparar respuesta y telemetría con campos permitidos.

5. Examinar migraciones/cuentas previas cuando estén incluidas en el perfil.

### Interpretación del ejemplo

La persistencia del atributo extra y el default distinto fallan sus criterios técnicos. La necesidad del campo de referencia se justifica humanamente.

<a id="C05_casos"></a>

## C05. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Campo permitido: operación funcional sin sobreexposición.

- Campo extra: no se persiste ni propaga.

- Cliente manipulado: el servidor conserva los mínimos configurados.

### Evidencia que debe producir

Contratos fijados, defaults observados, solicitudes redactadas y lecturas de efecto.

### Qué aporta la persona responsable

Necesidad y proporcionalidad de campos y opciones.

> **Límite que debe quedar visible**
> Ocultar un campo en la interfaz no demuestra que el backend lo rechace.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C05",
  "checks": [
    "M01",
    "M02",
    "M05",
    "M08"
  ],
  "example_finding": "EXTRA_FIELD_AND_DEFAULT",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C06"></a>

## C06. Conservación, supresión, anonimización

Verificadores: M06, M09 | Fichas relacionadas: F05

### Qué significa técnicamente

Comprobar que las reglas de conservación aportadas se traducen en estados y acciones observables en todas las copias incluidas, sin reactivar usos desde un respaldo.

### Entradas necesarias

- Regla versionada: disparador, duración, acción y excepciones.

- Mapa de copias y resultados por destino, con restore aislado si se autoriza.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "retention_rule": "retention_profile_v1",
  "start_event": "purpose_completed",
  "action": "erase_or_restrict_as_approved"
}
```

#### Observación ilustrativa

```json
{
  "primary": "deleted",
  "cache": "accessible",
  "backup": "pending_expiry",
  "reported": "fully_deleted"
}
```

### Cómo lo comprobará el MCP

1. Calcular los vencimientos de ensayo usando la regla aportada y reloj controlado.

2. Verificar que una actualización ordinaria no prolonga arbitrariamente el inicio.

3. Contrastar orden y estado de cada destino del mapa.

4. Consultar residuos por las vías autorizadas y examinar excepciones.

5. En restore sintético, comprobar restricciones antes de reabrir acceso.

### Interpretación del ejemplo

Caché accesible y declaración de borrado total son fallos frente al alcance. Backup pendiente de expirar debe declararse como tal.

<a id="C06_casos"></a>

## C06. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Frontera antes/en/después del vencimiento de referencia.

- Un destino pendiente impide afirmar eliminación completa.

- Restore antiguo no reactiva usos prohibidos.

### Evidencia que debe producir

Regla, tiempos/casos independientes, estados por copia, búsquedas y acta del ensayo.

### Qué aporta la persona responsable

Plazo legal, excepción y anonimización suficiente.

> **Límite que debe quedar visible**
> El MCP no elige el plazo legal ni acredita anonimización por encontrar identificadores transformados.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C06",
  "checks": [
    "M06",
    "M09"
  ],
  "example_finding": "RESIDUAL_AND_FALSE_COMPLETION",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C07"></a>

## C07. Calidad y rectificación

Verificadores: M07, M09 | Fichas relacionadas: F06

### Qué significa técnicamente

Comprobar que una rectificación autorizada se propaga y que eventos o réplicas atrasadas no reponen el valor anterior.

### Entradas necesarias

- Caso sintético de rectificación y destinos relevantes.

- Regla de versión/orden y mecanismos de consulta de estado.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "subject": "synthetic_A",
  "current_value": "corrected",
  "revision": 2
}
```

#### Observación ilustrativa

```json
{
  "late_event_revision": 1,
  "replica_value": "old_value",
  "replica_revision": 1
}
```

### Cómo lo comprobará el MCP

1. Sembrar el valor original en los destinos incluidos.

2. Ejecutar la rectificación de prueba a través del mecanismo existente.

3. Consultar estado primario, réplicas y consumidores tras la ventana acordada.

4. Reinyectar el evento antiguo o revisar su evidencia.

5. Comprobar que la respuesta y los usos posteriores mantienen la revisión vigente.

### Interpretación del ejemplo

La réplica que vuelve al valor antiguo evidencia una brecha. Una réplica aún dentro de su ventana declarada se informa con contexto, sin ocultar el retraso.

<a id="C07_casos"></a>

## C07. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Rectificación válida llega a destinos esperados.

- Evento antiguo no sobrescribe revisión nueva.

- Destino caído queda pendiente explícito hasta reconciliar.

### Evidencia que debe producir

Secuencias/versiones, valores sintéticos referenciados y estados por destino.

### Qué aporta la persona responsable

Procedencia y alcance de la rectificación.

> **Límite que debe quedar visible**
> Determinar qué dato es correcto y si procede rectificarlo requiere revisión competente.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C07",
  "checks": [
    "M07",
    "M09"
  ],
  "example_finding": "OLD_VALUE_REINTRODUCED",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C08"></a>

## C08. Acceso y derechos

Verificadores: M05, M07 | Fichas relacionadas: F06

### Qué significa técnicamente

Verificar el funcionamiento técnico del procedimiento de acceso y tramitación de derechos: ingreso, identidad referenciada, localización, tiempos y entrega.

### Entradas necesarias

- Expediente o caso sintético con decisión de identidad/representación aportada.

- Reglas temporales versionadas e inventario de fuentes incluidas.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "case": "synthetic_case_A",
  "received_at": "T0",
  "requester": "subject_A"
}
```

#### Observación ilustrativa

```json
{
  "reassigned_received_at": "T1",
  "download_actor": "subject_B",
  "download_allowed": true
}
```

### Cómo lo comprobará el MCP

1. Registrar/leer el instante original por un canal de prueba ya existente.

2. Derivar o reasignar y volver a comprobar la marca original.

3. Contrastar fuentes buscadas con inventario del alcance.

4. Ensayar entrega con identidad válida y con otra cuenta.

5. Comparar fechas con fixtures independientes de las reglas aportadas.

### Interpretación del ejemplo

Reiniciar el ingreso o permitir descarga ajena falla el criterio técnico. La representación y respuesta se deciden por persona.

<a id="C08_casos"></a>

## C08. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Reasignación no cambia recepción original.

- Entrega ajena o enlace vencido se deniega.

- Fuente no disponible permanece como brecha y no se informa respuesta completa falsa.

### Evidencia que debe producir

Folio, historial redactado, cálculo temporal y observaciones de acceso/entrega.

### Qué aporta la persona responsable

Proporcionalidad de identidad, representación y respuesta.

> **Límite que debe quedar visible**
> No se introduce un gestor de derechos nuevo en el MCP. Se examina el procedimiento existente.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C08",
  "checks": [
    "M05",
    "M07"
  ],
  "example_finding": "TIMELINE_AND_DELIVERY_FAILURE",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C09"></a>

## C09. Supresión, oposición y bloqueo

Verificadores: M05, M07, M09 | Fichas relacionadas: F05, F06

### Qué significa técnicamente

Comprobar que un bloqueo, oposición o supresión restringe efectivamente los usos indicados, también fuera de la API interactiva.

### Entradas necesarias

- Decisión/perfil de restricción aportados y usos prohibidos.

- Rutas API, worker, batch, exportación y analítica del alcance.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "subject": "synthetic_A",
  "restricted_uses": [
    "export",
    "analytics"
  ]
}
```

#### Observación ilustrativa

```json
{
  "api_export": "denied",
  "queued_export": "sent",
  "analytics_batch": "processed"
}
```

### Cómo lo comprobará el MCP

1. Preparar tareas sintéticas pendientes antes de aplicar la restricción.

2. Aplicarla mediante la función de prueba existente.

3. Repetir acciones interactivas y liberar tareas pendientes.

4. Consultar destinos para detectar efectos realizados pese a la denegación superficial.

5. Comparar cada ruta y reportar las no observadas.

### Interpretación del ejemplo

La API deniega, pero worker y batch no respetan la restricción. El control no pasa en el conjunto de rutas examinadas.

<a id="C09_casos"></a>

## C09. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Todas las rutas del plan respetan restricción vigente.

- Tarea encolada antes del bloqueo revalida al ejecutar.

- Repetición no afecta a un titular de control.

### Evidencia que debe producir

Versión de decisión, plan de rutas y observaciones de denegación/efectos.

### Qué aporta la persona responsable

Causales, excepciones y alcance de la restricción.

> **Límite que debe quedar visible**
> Una oposición o bloqueo no implica necesariamente borrar todos los datos. El criterio procede de la decisión aportada.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C09",
  "checks": [
    "M05",
    "M07",
    "M09"
  ],
  "example_finding": "QUEUED_RESTRICTED_USE",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C10"></a>

## C10. Portabilidad

Verificadores: M05, M07 | Fichas relacionadas: F06

### Qué significa técnicamente

Verificar estructura, cobertura, autenticación y ausencia de datos ajenos en una exportación de portabilidad cuando el supuesto sea aplicable.

### Entradas necesarias

- Perfil de portabilidad y contrato de exportación revisados.

- Titulares sintéticos e inventario de campos/fuentes que deben incluirse.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "export_subject": "A",
  "format": "structured_contract_v1",
  "expected_sources": [
    "profile",
    "orders"
  ]
}
```

#### Observación ilustrativa

```json
{
  "included_sources": [
    "profile"
  ],
  "contains_subject_B": true
}
```

### Cómo lo comprobará el MCP

1. Solicitar exportación sintética por la vía existente.

2. Validar estructura/tipos contra contrato de referencia.

3. Comparar campos y fuentes con el conjunto esperado.

4. Buscar marcadores de otro titular y probar autorización de descarga.

5. Examinar transmisión directa sólo si está en el alcance y existe capacidad autorizada.

### Interpretación del ejemplo

Fuente faltante y dato ajeno fallan criterios distintos. Un archivo JSON no demuestra por sí solo una exportación completa o interoperable.

<a id="C10_casos"></a>

## C10. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Conjunto esperado completo, parseable y autorizado.

- Cuenta ajena/enlace vencido no accede.

- Fuente ausente o formato inválido quedan explícitos.

### Evidencia que debe producir

Contrato, manifest de exportación, validación y marcadores sintéticos redactados.

### Qué aporta la persona responsable

Aplicabilidad, alcance y viabilidad de transmisión directa.

> **Límite que debe quedar visible**
> Aplicabilidad, alcance jurídico y viabilidad del mecanismo requieren decisión competente.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C10",
  "checks": [
    "M05",
    "M07"
  ],
  "example_finding": "INCOMPLETE_AND_CROSS_SUBJECT_EXPORT",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C11"></a>

## C11. Confidencialidad y acceso

Verificadores: M02, M04, M05, M11 | Fichas relacionadas: F04

### Qué significa técnicamente

Comprobar autorización en una capa confiable por actor, recurso, acción, campo, organización y contexto, además de revocación y accesos de soporte.

### Entradas necesarias

- Matriz de permisos aprobada y casos positivos/negativos.

- Dos titulares/tenants de prueba y observación de efectos.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "actor": "tenant_A_user",
  "resource_owner": "tenant_B",
  "expected": "deny"
}
```

#### Observación ilustrativa

```json
{
  "http_status": 403,
  "resource_modified": true
}
```

### Cómo lo comprobará el MCP

1. Obtener propietario y tenant desde el contexto confiable de servidor.

2. Ejecutar acciones positivas y variaciones de ID/rol/campo/finalidad.

3. Repetir en recursos anidados, batch, soporte y servicios soportados.

4. Revocar permisos/sesión de prueba y observar comportamiento posterior.

5. Comprobar respuesta y estado real de datos/destinos.

### Interpretación del ejemplo

El 403 con modificación demuestra un efecto prohibido pese al código de respuesta. Cifrado o login exitoso no compensan esa falla.

<a id="C11_casos"></a>

## C11. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Actor ajeno no lee ni modifica.

- Campo privilegiado no se asigna desde cliente.

- Permiso revocado no persiste indebidamente en sesión/caché.

### Evidencia que debe producir

Matriz fijada, identidades sintéticas, casos y snapshots mínimos de efecto.

### Qué aporta la persona responsable

Justificación del mínimo privilegio y excepciones.

> **Límite que debe quedar visible**
> La matriz se justifica humanamente. El MCP comprueba su aplicación, no inventa los permisos del negocio.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C11",
  "checks": [
    "M02",
    "M04",
    "M05",
    "M11"
  ],
  "example_finding": "DENIED_RESPONSE_WITH_SIDE_EFFECT",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C12"></a>

## C12. Seguridad y eficacia

Verificadores: M01, M02, M04, M05, M06, M11, M12 | Fichas relacionadas: F04, F10

### Qué significa técnicamente

Relacionar medidas seleccionadas con ensayos, hallazgos, correcciones y retests de una versión concreta. No basta presentar una lista de herramientas instaladas.

### Entradas necesarias

- Perfil de riesgo/medidas aportado y manifest del artefacto/configuración.

- Reportes SAST/SCA/secretos y pruebas funcionales/de seguridad pertinentes.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "artifact": "build_A",
  "mandatory_checks": [
    "M05",
    "M11"
  ],
  "baseline": "security_v1"
}
```

#### Observación ilustrativa

```json
{
  "M05_artifact": "build_A",
  "M11_artifact": "build_B",
  "overall_claim": "verified"
}
```

### Cómo lo comprobará el MCP

1. Cargar controles seleccionados y criterios para el alcance.

2. Comprobar herramienta, versión, parámetros y entradas de cada reporte.

3. Relacionar resultado con artefacto, configuración y entorno.

4. Verificar retest después de corrección y casos no ejecutados.

5. Emitir cobertura y brechas sin convertir un escáner limpio en seguridad global.

### Interpretación del ejemplo

Un reporte de build_B no verifica build_A. La conclusión agregada debe conservar la falta de evidencia pertinente.

<a id="C12_casos"></a>

## C12. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Misma versión y criterios ejecutados: evidencia técnica utilizable.

- Cambio de artefacto/configuración: no heredar resultado.

- Hallazgo corregido sin retest: eficacia no demostrada.

### Evidencia que debe producir

Manifest, versiones de herramientas, hallazgos, referencias de corrección y retests.

### Qué aporta la persona responsable

Adecuación al riesgo y suficiencia global.

> **Límite que debe quedar visible**
> La suficiencia de las medidas y su adecuación al riesgo requieren análisis humano.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C12",
  "checks": [
    "M01",
    "M02",
    "M04",
    "M05",
    "M06",
    "M11",
    "M12"
  ],
  "example_finding": "OTHER_ARTIFACT_EVIDENCE",
  "technical_result": "inconclusive",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C13"></a>

## C13. Vulneraciones e informes

Verificadores: M02, M06, M11, M12 | Fichas relacionadas: F07

### Qué significa técnicamente

Verificar que las capacidades de detección y evidencia producen señales recibidas, cronología y antecedentes útiles en un ejercicio autorizado.

### Entradas necesarias

- Guion y señales/receptores de prueba, expediente y cronología.

- Permisos de evidencia, versiones afectadas y decisiones aportadas.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "signal": "synthetic_bulk_access",
  "test_receiver": "incident_sink",
  "expected": "received"
}
```

#### Observación ilustrativa

```json
{
  "alert_configured": true,
  "receiver_receipt": false,
  "timeline_missing": true
}
```

### Cómo lo comprobará el MCP

1. Activar sólo la señal sintética prevista en entorno aislado.

2. Correlacionar origen, recepción, folio/contexto y asignación existentes.

3. Examinar cronología y distinguir hechos de estimaciones cuando son estructurados.

4. Probar acceso limitado e integridad del expediente de ensayo.

5. Contrastar evidencia de recuperación y referencias a decisiones humanas.

### Interpretación del ejemplo

Una regla de alerta configurada sin recepción comprobada no pasa el criterio de entrega. No se enviarán avisos reales desde el MCP.

<a id="C13_casos"></a>

## C13. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Señal produce recepción y correlación.

- Cuenta sin permiso no lee/modifica evidencia.

- Decisión de comunicar ausente permanece pendiente, no generada por el modelo.

### Evidencia que debe producir

Guion, recibo del sink de prueba, cronología redactada y pruebas de integridad/acceso.

### Qué aporta la persona responsable

Necesidad, causal, destinatarios y decisión de comunicar.

> **Límite que debe quedar visible**
> El MCP no decide si el hecho obliga a comunicar ni quiénes deben ser los destinatarios.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C13",
  "checks": [
    "M02",
    "M06",
    "M11",
    "M12"
  ],
  "example_finding": "ALERT_RECEIPT_NOT_DEMONSTRATED",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C14"></a>

## C14. Cesión entre responsables

Verificadores: M05, M08, M10 | Fichas relacionadas: F08

### Qué significa técnicamente

Comparar la comunicación o cesión a un destinatario con la finalidad, campos y decisión aportadas, y comprobar controles previos al envío.

### Entradas necesarias

- Destinatarios/finalidades y contratos técnicos aportados.

- Perfil de integración y captura sintética del envío.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "recipient": "partner_A",
  "purpose": "approved_exchange",
  "fields": [
    "account_ref"
  ]
}
```

#### Observación ilustrativa

```json
{
  "recipient": "partner_B",
  "fields": [
    "account_ref",
    "health_note"
  ],
  "sent": true
}
```

### Cómo lo comprobará el MCP

1. Resolver destinatario y tratamiento de la integración examinada.

2. Comparar campos/finalidad/destino con la revisión fijada.

3. Ensayar cambio de destinatario o scope sin habilitar envío real.

4. Observar si la aplicación impide o escala antes de transmitir.

5. Conservar el instrumento aportado sólo como referencia de decisión humana.

### Interpretación del ejemplo

Destino y campo no aprobados, enviados en el escenario, incumplen el criterio preventivo examinado.

<a id="C14_casos"></a>

## C14. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Destinatario/campos permitidos funcionan.

- Destinatario distinto se detiene antes del efecto.

- Alerta posterior se registra como detección, no prevención exitosa.

### Evidencia que debe producir

Manifest de destinatario/decisión, contrato técnico y captura sintética redactada.

### Qué aporta la persona responsable

Validez del instrumento, cesión y base jurídica.

> **Límite que debe quedar visible**
> Validez del instrumento y fundamento de la cesión no los decide el verificador.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C14",
  "checks": [
    "M05",
    "M08",
    "M10"
  ],
  "example_finding": "UNAPPROVED_RECIPIENT",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C15"></a>

## C15. Encargados / subencargados

Verificadores: M01, M09, M10, M11 | Fichas relacionadas: F08

### Qué significa técnicamente

Contrastar la integración efectiva de un encargado con instrucciones, permisos, ubicación declarada y capacidades de salida aportadas.

### Entradas necesarias

- Inventario proveedor/subencargados y contrato técnico de datos.

- Configuración/permisos, soporte, regiones y perfiles de baja/supresión sintéticos.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "provider": "processor_A",
  "allowed_fields": [
    "delivery_ref"
  ],
  "test_credential": "credential_v2"
}
```

#### Observación ilustrativa

```json
{
  "extra_field": "email",
  "old_credential_v1_still_works": true
}
```

### Cómo lo comprobará el MCP

1. Comparar SDK, API y captura con el inventario y datos permitidos.

2. Ensayar una operación ajena con identidad de integración de prueba.

3. Observar rotación/revocación y comportamiento de configuración antigua.

4. Examinar baja, tareas detenidas y estados de copias/confirmaciones aportadas.

5. Separar observación directa de declaración externa del proveedor.

### Interpretación del ejemplo

Dato extra y credencial antigua efectiva generan fallos diferenciados. Un recibo externo conserva su origen y alcance de confianza.

<a id="C15_casos"></a>

## C15. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Integración transmite sólo atributos aprobados.

- Permiso ajeno y secreto revocado no sirven.

- Baja con copias pendientes no se declara concluida completamente.

### Evidencia que debe producir

Captura, permisos/roles referenciados, recibos de rotación/baja y estados de destino.

### Qué aporta la persona responsable

Validez de contrato/instrucciones y certeza externa.

> **Límite que debe quedar visible**
> Contrato, instrucciones válidas y certeza de la evidencia externa requieren revisión competente.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C15",
  "checks": [
    "M01",
    "M09",
    "M10",
    "M11"
  ],
  "example_finding": "EXTRA_FIELD_AND_ACTIVE_OLD_CREDENTIAL",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C16"></a>

## C16. EIPD

Verificadores: M08, M12 | Fichas relacionadas: F09

### Qué significa técnicamente

Comprobar existencia y correspondencia de la evaluación previa cuando el caso ha sido declarado sujeto a ella, y observar su condición técnica de activación.

### Entradas necesarias

- Decisión aportada de aplicabilidad, manifest EIPD y medidas.

- Revisión/alcance de aplicación y perfil de condición previa.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "treatment": "T_A",
  "assessment_required": true,
  "architecture_revision": "rev3"
}
```

#### Observación ilustrativa

```json
{
  "assessment_scope": "T_B:rev1",
  "feature_activated": true
}
```

### Cómo lo comprobará el MCP

1. Leer el supuesto aportado, sin inferir procedencia jurídica por un campo aislado.

2. Comparar tratamiento, revisión, arquitectura, aprobador y medidas referenciados.

3. Resolver vínculos entre medidas, controles, pruebas y evidencia.

4. Ensayar omisión o documento de otro alcance en entorno sintético.

5. Reportar falta de condición y revisión sustantiva pendiente por separado.

### Interpretación del ejemplo

Documento de otro tratamiento/revisión no satisface el vínculo de alcance. Si el ensayo activa igualmente, existe fallo técnico adicional.

<a id="C16_casos"></a>

## C16. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Documento pertinente: metadatos coherentes, sin juicio de suficiencia.

- Ausente o ajeno: condición no satisfecha.

- Medida sin prueba: brecha de evidencia.

### Evidencia que debe producir

Manifest, referencias/versiones, grafo medida-control-prueba y respuesta de activación.

### Qué aporta la persona responsable

Procedencia y suficiencia de EIPD.

> **Límite que debe quedar visible**
> Encontrar un PDF o una firma no demuestra que la evaluación sea adecuada.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C16",
  "checks": [
    "M08",
    "M12"
  ],
  "example_finding": "ASSESSMENT_SCOPE_AND_ACTIVATION",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C17"></a>

## C17. Datos sensibles

Verificadores: M01, M02, M05, M08, M10 | Fichas relacionadas: F09

### Qué significa técnicamente

Verificar que las restricciones definidas para categorías especiales alcanzan campos, inferencias y rutas de exposición incluidas en el perfil.

### Entradas necesarias

- Clasificación y condiciones revisadas de datos explícitos e inferidos.

- Matriz de acceso, flujos, logs y destinos del alcance.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "field": "risk_attribute",
  "classification": "special_category_by_profile",
  "allowed_sink": "restricted_store"
}
```

#### Observación ilustrativa

```json
{
  "derived_attribute": "risk_attribute",
  "analytics_received": true
}
```

### Cómo lo comprobará el MCP

1. Localizar atributos clasificados y derivados declarados en el inventario.

2. Comparar contratos, permisos y destinos con el perfil de restricciones.

3. Inyectar marcadores sintéticos y recorrer rutas previstas.

4. Consultar salidas, sinks y copias examinados.

5. Informar inferencias o fuentes no reconocidas sin fingir clasificación exhaustiva.

### Interpretación del ejemplo

Un atributo derivado incluido en el perfil no queda exento por no ser un campo de entrada. El envío a analítica falla si está prohibido por ese perfil.

<a id="C17_casos"></a>

## C17. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Cuenta autorizada accede según mínimo definido.

- Cuenta ajena y sink prohibido no reciben datos.

- Campo ambiguo no clasificado requiere revisión.

### Evidencia que debe producir

Clasificación aportada, rutas/campos, canarios y observaciones de acceso/exposición.

### Qué aporta la persona responsable

Clasificación jurídica, fundamento y excepción.

> **Límite que debe quedar visible**
> Clasificación jurídica, fundamento y excepción continúan bajo responsabilidad humana.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C17",
  "checks": [
    "M01",
    "M02",
    "M05",
    "M08",
    "M10"
  ],
  "example_finding": "RESTRICTED_DERIVED_DATA_EXPOSED",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C18"></a>

## C18. Salud / perfil biológico

Verificadores: M02, M05, M06, M08, M09, M10 | Fichas relacionadas: F09

### Qué significa técnicamente

Comprobar las restricciones técnicas aportadas para datos de salud o perfil biológico en accesos, finalidad, conservación y publicación.

### Entradas necesarias

- Perfil sectorial aportado con operaciones, acceso y condiciones.

- Datos sintéticos y adaptadores de almacenamiento, API y telemetría.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "purpose": "care_profile",
  "allowed_actor": "authorized_role",
  "public_output": false
}
```

#### Observación ilustrativa

```json
{
  "request_actor": "support_without_scope",
  "health_record_returned": true
}
```

### Cómo lo comprobará el MCP

1. Fijar supuestos y condiciones aportados para la población/dato.

2. Probar permisos de consulta, modificación y exportación.

3. Contrastar rutas de urgencia sólo si el perfil las define.

4. Buscar marcadores en publicación, logs y terceros.

5. Comprobar conservación/restricción contra la regla específica aportada.

### Interpretación del ejemplo

El soporte sin scope no debe recibir el registro sintético. El MCP no crea una excepción de urgencia para justificar el acceso.

<a id="C18_casos"></a>

## C18. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Uso permitido y mínimo funcional.

- Acceso sin rol/finalidad se deniega sin efecto.

- Publicación/log no exponen marcadores prohibidos.

### Evidencia que debe producir

Versión del perfil, matriz/casos, salida redactada y observaciones de stores/sinks.

### Qué aporta la persona responsable

Restricciones sectoriales y condiciones excepcionales.

> **Límite que debe quedar visible**
> Reglas sectoriales, condiciones excepcionales y licitud de cada uso se validan por persona.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C18",
  "checks": [
    "M02",
    "M05",
    "M06",
    "M08",
    "M09",
    "M10"
  ],
  "example_finding": "HEALTH_DATA_ACCESS_OUT_OF_SCOPE",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C19"></a>

## C19. Biometría

Verificadores: M01, M02, M05, M09, M11 | Fichas relacionadas: F09

### Qué significa técnicamente

Examinar almacenamiento, exposición y eliminación/restricción de plantillas biométricas sintéticas según un perfil revisado.

### Entradas necesarias

- Inventario de muestra/plantilla, destino, permisos y retención.

- Artefacto, almacén seguro y canales de observabilidad del alcance.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "template": "synthetic_template_A",
  "allowed_store": "secure_profile",
  "log_allowed": false
}
```

#### Observación ilustrativa

```json
{
  "template_found_in_crash_dump": true,
  "deletion_receipt": "success",
  "template_accessible": true
}
```

### Cómo lo comprobará el MCP

1. Identificar muestra, plantilla y datos derivados declarados.

2. Contrastar protección y acceso con baseline del perfil.

3. Buscar canarios en paquete, disco, logs y crash según plataforma.

4. Invocar sólo procedimiento sintético existente y reconciliar resultado.

5. Distinguir recibido, restringido, eliminado y copia pendiente.

### Interpretación del ejemplo

Fuga a crash y residuo accesible contradicen el criterio técnico, aunque exista recibo de éxito.

<a id="C19_casos"></a>

## C19. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Plantilla sintética protegida y acceso mínimo.

- No aparece en sinks/paquete prohibidos.

- Estado tras supresión coincide con consulta real.

### Evidencia que debe producir

Metadatos de almacenamiento/clave, búsqueda de marcador y estado por destino.

### Qué aporta la persona responsable

Fundamento, necesidad, aviso y condiciones jurídicas.

> **Límite que debe quedar visible**
> La necesidad de biometría, el fundamento y la suficiencia del aviso no los determina el MCP.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C19",
  "checks": [
    "M01",
    "M02",
    "M05",
    "M09",
    "M11"
  ],
  "example_finding": "BIOMETRIC_RESIDUAL_AND_CRASH_LEAK",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C20"></a>

## C20. Niños, niñas y adolescentes

Verificadores: M05, M07, M08, M12 | Fichas relacionadas: F09

### Qué significa técnicamente

Comprobar reglas de edad y representación ya definidas para un perfil, sin codificar un umbral jurídico universal en el verificador.

### Entradas necesarias

- Perfil de edades, excepciones y representación revisadas.

- Casos sintéticos y oráculos esperados antes/en/después de cada frontera.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "age_rule": "approved_age_profile_v1",
  "representation_required_for_case": true
}
```

#### Observación ilustrativa

```json
{
  "representation_verified": false,
  "restricted_operation_allowed": true
}
```

### Cómo lo comprobará el MCP

1. Cargar la versión del perfil y las decisiones pertinentes.

2. Ejecutar casos frontera y excepciones aportados.

3. Separar permiso OS, identidad y representación en las observaciones.

4. Probar intento de representante ajeno o sin facultad en caso sintético.

5. Examinar que ningún dato se entregue antes de resolver la condición prevista.

### Interpretación del ejemplo

El caso que requiere representación no habilita la operación si ésta falta. La regla aplicable proviene del perfil revisado.

<a id="C20_casos"></a>

## C20. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Fronteras temporales/edad coinciden con fixtures independientes.

- Representación insuficiente no revela datos.

- Excepción se prueba sólo si figura en el perfil.

### Evidencia que debe producir

Regla versionada, caso sintético, referencias de condición y efecto observado.

### Qué aporta la persona responsable

Límites, representación y excepciones jurídicamente válidos.

> **Límite que debe quedar visible**
> Interés superior, autonomía, límites legales y representación válida requieren evaluación humana.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C20",
  "checks": [
    "M05",
    "M07",
    "M08",
    "M12"
  ],
  "example_finding": "REPRESENTATION_CONDITION_BYPASS",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C21"></a>

## C21. Investigación / estadística / interés público

Verificadores: M05, M08, M10 | Fichas relacionadas: F09

### Qué significa técnicamente

Comprobar segregación técnica de datos/finalidades en tratamientos de investigación, estadística o interés público incluidos en el perfil.

### Entradas necesarias

- Clasificación del tratamiento y finalidades/actores permitidos.

- Conjunto sintético, integraciones y restricciones de publicación/reutilización.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "dataset": "research_synthetic",
  "allowed_purpose": "approved_research"
}
```

#### Observación ilustrativa

```json
{
  "consumer_purpose": "marketing",
  "dataset_exported": true
}
```

### Cómo lo comprobará el MCP

1. Resolver dataset, revisión, finalidad y reglas de segregación.

2. Probar consulta/uso permitido con identidad sintética.

3. Intentar reutilización para una finalidad ajena sin decisión nueva.

4. Examinar exportación/publicación y destinos.

5. Conservar límites de la evaluación de anonimización y del perfil aportado.

### Interpretación del ejemplo

El marketing sintético no obtiene el conjunto si esa reutilización no está autorizada en la referencia.

<a id="C21_casos"></a>

## C21. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Uso de investigación autorizado funciona.

- Finalidad ajena se bloquea sin envío.

- Publicación o inferencia no inspeccionada queda como brecha.

### Evidencia que debe producir

Matriz de finalidad/actor, manifest de dataset y observaciones de envío/consulta.

### Qué aporta la persona responsable

Aplicabilidad y licitud de investigación/estadística/interés público.

> **Límite que debe quedar visible**
> Aplicabilidad del supuesto, licitud de reutilización y anonimización suficiente son humanas.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C21",
  "checks": [
    "M05",
    "M08",
    "M10"
  ],
  "example_finding": "RESEARCH_PURPOSE_REUSE",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C22"></a>

## C22. Geolocalización

Verificadores: M01, M02, M05, M08, M10 | Fichas relacionadas: F09

### Qué significa técnicamente

Contrastar permisos y comportamiento de geolocalización con precisión, frecuencia, segundo plano, finalidad y SDK aprobados.

### Entradas necesarias

- Perfil de ubicación revisado y variantes de plataforma.

- Artefacto/configuración, dispositivo de prueba o evidencia verificable y observación de tráfico.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "permission": "denied",
  "background_capture_allowed": false,
  "destination": "approved_service"
}
```

#### Observación ilustrativa

```json
{
  "location_sent_after_denial": true,
  "sender": "third_party_sdk"
}
```

### Cómo lo comprobará el MCP

1. Extraer permisos solicitados, uso de sensores y SDK reconocidos.

2. Comparar con el perfil de finalidad y mínima captura aportado.

3. Rechazar/revocar permiso en entorno de prueba nativo autorizado.

4. Observar captura alternativa, segundo plano y destinos.

5. Informar qué dispositivo/variante y ventana de observación se examinaron.

### Interpretación del ejemplo

La captura/envío pese al rechazo falla el criterio definido. Un permiso declarado en manifest no demuestra el comportamiento real.

<a id="C22_casos"></a>

## C22. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Permiso y alcance permitido producen sólo la captura prevista.

- Rechazo no activa vía alternativa no aprobada.

- SDK/destino nuevo queda identificado.

### Evidencia que debe producir

Permisos/configuración, variante de dispositivo y captura sintética redactada.

### Qué aporta la persona responsable

Necesidad, proporcionalidad y fundamento de geolocalización.

> **Límite que debe quedar visible**
> Necesidad, proporcionalidad y fundamento de la ubicación se justifican humanamente.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C22",
  "checks": [
    "M01",
    "M02",
    "M05",
    "M08",
    "M10"
  ],
  "example_finding": "LOCATION_SENT_AFTER_DENIAL",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C23"></a>

## C23. Perfiles / decisiones automatizadas

Verificadores: M01, M05, M07, M12 | Fichas relacionadas: F09

### Qué significa técnicamente

Comprobar trazabilidad de la versión de una regla/modelo y funcionamiento técnico del canal de revisión humana en el sistema existente.

### Entradas necesarias

- Inventario/modelo o regla, versiones y decisiones referenciadas.

- Perfil sintético del canal humano y permisos de expediente.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "decision_model": "model_v2",
  "review_channel": "existing_review_flow"
}
```

#### Observación ilustrativa

```json
{
  "explanation_model": "model_v1",
  "review_request_delivered": false
}
```

### Cómo lo comprobará el MCP

1. Relacionar decisión sintética con regla/modelo, entradas referenciadas y versión.

2. Contrastar explicación/evidencia con esa misma versión.

3. Solicitar revisión sintética por el canal existente.

4. Comprobar recepción, asignación y acceso limitado al expediente.

5. Separar recepción técnica de autoridad y revisión sustantiva.

### Interpretación del ejemplo

Explicación de otra versión y falta de entrega se señalan. Recibir un email tampoco prueba una intervención efectiva.

<a id="C23_casos"></a>

## C23. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Misma decisión y explicación conservan versión coherente.

- Canal recibe solicitud y tercero no accede.

- Cambio de modelo conserva historial y referencia de revisión pertinente.

### Evidencia que debe producir

Manifest de versión/decisión, referencias de explicación y recibos del flujo de prueba.

### Qué aporta la persona responsable

Garantías sustantivas y autoridad real de intervención.

> **Límite que debe quedar visible**
> Garantías, explicación suficiente y autoridad real de quien interviene requieren persona.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C23",
  "checks": [
    "M01",
    "M05",
    "M07",
    "M12"
  ],
  "example_finding": "MODEL_AND_REVIEW_MISMATCH",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C24"></a>

## C24. Transferencia internacional

Verificadores: M01, M08, M10 | Fichas relacionadas: F01, F08

### Qué significa técnicamente

Identificar diferencias de destino y ubicación declarada, y examinar controles técnicos previos al envío cuando cambia el flujo.

### Entradas necesarias

- Inventario de destinos/regiones, soporte remoto y subencargados.

- Decisiones aportadas y perfil de tráfico/egress de prueba.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "destination": "approved_endpoint",
  "processing_region": "reviewed_region"
}
```

#### Observación ilustrativa

```json
{
  "new_support_region": "unknown",
  "redirect_to": "unapproved_endpoint",
  "data_sent": true
}
```

### Cómo lo comprobará el MCP

1. Extraer destino, SDK, región y soporte declarados/observados.

2. Comparar con la revisión aportada para el tratamiento.

3. Ensayar un destino/redirect no aprobado sin datos reales.

4. Comprobar prevención antes de envío y distinguir alertas posteriores.

5. Marcar ubicación desconocida y revisión de mecanismo aplicable.

### Interpretación del ejemplo

Un destino redirigido no aprobado que recibe datos falla el control preventivo. La ubicación desconocida permanece pendiente.

<a id="C24_casos"></a>

## C24. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Destino aprobado funciona dentro del scope.

- Destino o redirect ajeno no recibe datos.

- DNS/IP no se usan como prueba suficiente de ubicación efectiva del tratamiento.

### Evidencia que debe producir

Inventario, revisión, configuración y captura de tráfico sintético autorizada.

### Qué aporta la persona responsable

Existencia de transferencia y mecanismo jurídico válido.

> **Límite que debe quedar visible**
> Existencia jurídica de transferencia y garantías/mecanismo aplicable se resuelven humanamente.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C24",
  "checks": [
    "M01",
    "M08",
    "M10"
  ],
  "example_finding": "UNAPPROVED_REDIRECT_SENT",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C25"></a>

## C25. Datos de obligaciones económicas

Verificadores: M05, M07, M08, M09 | Fichas relacionadas: F06

### Qué significa técnicamente

Verificar reglas aportadas de elegibilidad, vigencia, actualización y comunicación de datos de obligaciones económicas, cuando el perfil sea aplicable.

### Entradas necesarias

- Reglas sectoriales expresadas en un perfil revisado y casos esperados.

- Registros sintéticos y rutas de consulta/actualización/comunicación.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "rule": "approved_economic_profile_v1",
  "test_record_eligible": false
}
```

#### Observación ilustrativa

```json
{
  "ineligible_record_communicated": true,
  "old_status_reintroduced": true
}
```

### Cómo lo comprobará el MCP

1. Cargar perfil y casos límite sin inventar causales ni plazos.

2. Preparar registros sintéticos elegibles y no elegibles.

3. Probar consulta, comunicación y actualización según regla.

4. Inyectar evento atrasado cuando el escenario lo autorice.

5. Comparar efectos y persistencia con oráculos aportados.

### Interpretación del ejemplo

Registro definido como no elegible no debe comunicarse y una actualización vieja no repone un estado inválido.

<a id="C25_casos"></a>

## C25. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Casos permitidos conservan funcionalidad.

- Frontera/condición no elegible se respeta.

- Corrección actual no es revertida por estado viejo.

### Evidencia que debe producir

Versión de regla, fixture esperada y efectos observados en comunicaciones/almacenes.

### Qué aporta la persona responsable

Régimen aplicable, causal y condiciones jurídicas.

> **Límite que debe quedar visible**
> Causal, régimen y plazos válidos requieren revisión especializada. No se presumen universales.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C25",
  "checks": [
    "M05",
    "M07",
    "M08",
    "M09"
  ],
  "example_finding": "INELIGIBLE_DATA_COMMUNICATED",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C26"></a>

## C26. Sector público / regímenes especiales

Verificadores: M05, M08, M12 | Fichas relacionadas: F01

### Qué significa técnicamente

Contrastar límites de función y finalidad del perfil público aportado con las consultas y usos técnicamente permitidos.

### Entradas necesarias

- Perfil de función/competencia/finalidad revisado para el tratamiento.

- Matriz de cuentas y acciones sintéticas, consultas y evidencia de acceso.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "role": "public_function_A",
  "allowed_purpose": "purpose_A"
}
```

#### Observación ilustrativa

```json
{
  "role": "public_function_B",
  "purpose": "purpose_A",
  "record_returned": true
}
```

### Cómo lo comprobará el MCP

1. Leer la competencia/finalidad aportadas como referencia, sin decidir su validez.

2. Resolver scopes técnicos para cuentas/funciones del ensayo.

3. Probar consulta permitida y función ajena.

4. Observar exportación, intermediarios y campos devueltos.

5. Examinar registro de uso y razones de denegación sin contenidos personales.

### Interpretación del ejemplo

Una función fuera del perfil no obtiene datos sólo por pertenecer a la misma organización pública.

<a id="C26_casos"></a>

## C26. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Función y finalidad autorizadas operan según matriz.

- Función ajena o uso distinto se deniegan.

- Perfil especial ausente queda pendiente, no se hereda el privado automáticamente.

### Evidencia que debe producir

Perfil fijado, matriz/casos, scope real y respuestas/efectos redactados.

### Qué aporta la persona responsable

Competencia legal, finalidad pública y régimen especial.

> **Límite que debe quedar visible**
> Competencia legal, finalidad pública y régimen especial aplicable se deciden por persona.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C26",
  "checks": [
    "M05",
    "M08",
    "M12"
  ],
  "example_finding": "FUNCTION_SCOPE_BYPASS",
  "technical_result": "fail",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="C27"></a>

## C27. Prevención

Verificadores: M01, M08, M12 | Fichas relacionadas: F01, F07, F10

### Qué significa técnicamente

Comprobar consistencia y trazabilidad de antecedentes técnicos de prevención con inventario, riesgos, controles, protocolos y evidencia disponible.

### Entradas necesarias

- Índice de documentos/controles/protocolos del alcance y decisiones aportadas.

- Manifest de pruebas, incidentes/acciones y responsables referenciados.

### Ejemplo: referencia frente a observación

#### Referencia del escenario

```json
{
  "control": "C11",
  "protocol": "access_review_v1",
  "evidence_required": "authorization_test"
}
```

#### Observación ilustrativa

```json
{
  "protocol_exists": true,
  "test_evidence_missing": true,
  "claim": "certified"
}
```

### Cómo lo comprobará el MCP

1. Resolver referencias de protocolo, responsable, tratamiento y control.

2. Contrastar medidas con pruebas/evidencia de la revisión examinada.

3. Detectar enlaces rotos, versiones distintas y documentos sin alcance.

4. Separar existencia documental de actividad/eficacia demostradas.

5. Conservar decisiones y certificación sólo como antecedentes aportados con confianza declarada.

### Interpretación del ejemplo

Documento presente sin prueba no demuestra eficacia del control. El MCP no emite ni reproduce como propia una certificación.

<a id="C27_casos"></a>

## C27. Casos, evidencia y decisión humana

### Casos mínimos de prueba

- Enlaces y evidencia pertinentes se resuelven.

- Protocolo sin prueba queda como brecha.

- Texto libre que afirma certificación no cambia el resultado técnico.

### Evidencia que debe producir

Grafo documental-técnico, revisiones, manifest de pruebas y referencias faltantes.

### Qué aporta la persona responsable

Adopción del modelo, gestión organizativa y certificación.

> **Límite que debe quedar visible**
> Adopción del modelo, gestión organizativa y certificación corresponden a personas/entidades competentes.

### Cómo debería redactarse el resultado

Fragmento hipotético del reporte que se obtendría si el verificador ejecutara el ensayo descrito. Este ejemplo no es evidencia de una ejecución real.

```json
{
  "control": "C27",
  "checks": [
    "M01",
    "M08",
    "M12"
  ],
  "example_finding": "PREVENTION_EVIDENCE_MISSING",
  "technical_result": "inconclusive",
  "evidence_origin": "executed_by_verifier",
  "human_review": "pending",
  "legal_conclusion": "not_determined"
}
```

### Trazabilidad y aceptación

Relacionar el caso con el control, la ficha, la regla y la revisión del artefacto. El caso favorable debe conservar funcionalidad y el negativo debe comprobar la ausencia del efecto prohibido. Las rutas o destinos no inspeccionados permanecen en el reporte.

Si se recibe un reporte externo, se examinan integridad, versión, ámbito y confianza. No debe rotularse como una prueba ejecutada por el propio MCP. Un hash apoya la integridad del archivo, pero no garantiza que sus afirmaciones sean verdaderas.

Aplicación: web, api, mobile, desktop. El criterio se aplica a cada tratamiento/componente pertinente, sin presumir universalidad de supuestos condicionales.

<a id="M01_motor"></a>

## M01. Verificador: Inventario de datos y destinos

### Responsabilidad del módulo

Normalizar campos por componente/operación/path y comparar conjuntos con la revisión de inventario.

Controles relacionados: C01, C04, C05, C12, C15, C17, C19, C22, C23, C24, C27.

Modo de la memoria: S, asistido.

Entradas: inventario, esquemas, DTO, contratos API, formularios, migraciones, eventos, configuración y destinos. Salida normalizada: `(component, operation, direction, field_path, type, locator)` y `(component, destination_key, locator)`.

Procedimiento:

### Esqueleto de la lógica

```text
added_fields = observed_fields - approved_fields
added_destinations = observed_destinations - approved_destinations
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Un campo nuevo se informa con origen. Su clasificación y necesidad no se deducen sólo del nombre.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 24 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M02_motor"></a>

## M02. Verificador: Exposición en observabilidad

### Responsabilidad del módulo

Inyectar canarios sintéticos en un ensayo o examinar exportaciones autorizadas. Comparar sink/campo con política.

Controles relacionados: C05, C11, C12, C13, C17, C18, C19, C22.

Modo: A+S. Entradas: logs, tracing, crash, analytics, errores, cola fallida y política de campos/sinks permitidos.

En lectura, inspeccionar únicamente archivos o exportaciones autorizados, redactando coincidencias. Patrones ambiguos generan `review_required`. En ensayo aislado, usar canarios `SYNTH_<run-id>_<case-id>` e invocar rutas de prueba preconfiguradas. Consultar los sinks permitidos dentro de una ventana de ingestión y timeout definidos.

Canario exacto en sink prohibido: fallo técnico `CANARY_LEAK`. No respuesta de un sink: cobertura incompleta. Cero coincidencias con fuentes ausentes no es aprobado. Guardar matriz ruta/sink, ventana, coincidencias redactadas y correlación.

### Esqueleto de la lógica

```text
if canary_in_forbidden_sink: technical_failure
elif ambiguous_pattern: human_review
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Cero coincidencias no acredita ausencia de fuga si un sink no pudo inspeccionarse.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 10 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M03_motor"></a>

## M03. Verificador: Procedencia de datos de prueba

### Responsabilidad del módulo

Vincular dataset examinado con hash/manifest y revisar origen, transformaciones y salvaguardas.

Controles relacionados: .

Modo: S+M. Entradas: manifiesto de procedencia, fixtures/datasets/dumps autorizados, transformaciones y decisiones/salvaguardas aportadas.

Validar correspondencia del manifiesto con el hash del dataset examinado. Detectar identificadores mediante reglas declaradas y muestreo acotado. Reportar tamaño inspeccionado. Una copia declarada productiva sin la autorización o salvaguardas requeridas por el criterio genera hallazgo. Procedencia desconocida queda pendiente.

No considerar sintético un dataset sólo porque el detector no encontró patrones. No considerar anónimo un identificador sustituido por un hash. Suficiencia de anonimización y riesgo de reidentificación requieren revisión humana.

### Esqueleto de la lógica

```text
verify(dataset_hash == manifest_hash)
if production_copy and missing_required_decision: finding
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Muestrear debe declararse. Hash/seudónimo no prueba anonimización.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 3 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M04_motor"></a>

## M04. Verificador: Almacenamiento de contraseñas

### Responsabilidad del módulo

Leer rutas/formato/configuración reconocidos y contrastar KDF, sal y parámetros con baseline.

Controles relacionados: C11, C12.

Modo: A+S. Entradas: implementación de autenticación, biblioteca, configuración y política KDF. Opcionalmente tabla o metadatos de credenciales exclusivamente sintéticas.

Detectar rutas reconocidas de almacenamiento y verificación. Comparar algoritmo y parámetros con la baseline aportada. Identificar claro, cifrado reversible, hash rápido genérico y parámetros fuera del mínimo definido. En ensayo, dos usuarios con la misma contraseña sintética deben usar sales distintas y autenticar según lo previsto. Revisar también evidencia de migración cuando aplique.

Reglas: `PLAINTEXT_PASSWORD`, `REVERSIBLE_PASSWORD`, `FAST_HASH`, `PARAMETERS_BELOW_BASELINE`, `UNKNOWN_CREDENTIAL_FORMAT`. No fijar parámetros de seguridad por intuición ni exportar hashes o contraseñas productivas. Si la autenticación se delega a un IdP, describir qué pudo examinarse y qué evidencia falta.

### Esqueleto de la lógica

```text
check_kdf_format_and_parameters(policy)
verify_synthetic_password_behavior()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Auth delegada a IdP cambia el alcance observable. No se inventa una tabla local para pasar.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 2 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M05_motor"></a>

## M05. Verificador: Autorización por contexto

### Responsabilidad del módulo

Expandir matriz de casos permitidos/denegados y observar respuesta y efectos en cada ruta soportada.

Controles relacionados: C02, C03, C05, C08, C09, C10, C11, C12, C14, C17, C18, C19, C20, C21, C22, C23, C25, C26.

Modo: A+S. Entradas: matriz actor/acción/recurso/campo/tenant/finalidad, contratos y perfil de ensayo.

En lectura, revisar puntos de control identificables y resultados de pruebas aportados. No concluir autorización efectiva únicamente por encontrar middleware. En ensayo aislado, ejecutar casos positivos y negativos definidos contra una aplicación ya disponible, con dos titulares y dos tenants sintéticos.

Para cada caso: tomar referencias del estado inicial, invocar la operación con cuenta autorizada de prueba y comparar respuesta y efectos observables en DB/cola/exportación/proveedor mediante los adaptadores disponibles. Probar objeto ajeno, tenant ajeno, rol insuficiente, campo extra y finalidad alterada, según alcance.

### Esqueleto de la lógica

```text
for case in approved_authorization_plan:
    compare_response_and_effects(case)
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Un status de denegación no basta si se escribieron datos o se envió una exportación.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 54 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M06_motor"></a>

## M06. Verificador: Respaldos y restauración

### Responsabilidad del módulo

Contrastar configuración/ACL/cifrado/jobs y comprobar restore aislado con restricciones antes de abrir acceso.

Controles relacionados: C06, C12, C13, C18.

Modo: A+S. Entradas: configuración de copias, permisos, cifrado/KMS, retención aprobada, resultados de jobs y evidencia de restauración, con objetivos RPO/RTO aportados cuando corresponda.

Comparar configuración con baseline. Comprobar alcance, fecha, versión y resultados de los reportes. En un ensayo autorizado, invocar exclusivamente un procedimiento de restauración de prueba existente en namespace aislado. Verificar recuperación, acceso y aplicación de supresiones/bloqueos posteriores antes de abrir ese entorno.

Reglas: `BACKUP_JOB_FAILED`, `EXCESSIVE_BACKUP_ACCESS`, `BACKUP_POLICY_MISMATCH`, `DELETED_DATA_RESTORED`, `RECOVERY_OBJECTIVE_MISSED`. Medir duración con reloj monotónico si el verificador ejecutó el ensayo. Si sólo se aportó un informe, etiquetar la medición como reportada.

### Esqueleto de la lógica

```text
restore_to_isolated_namespace()
verify_restrictions_before_access()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Backup existente o cifrado no demuestra recuperabilidad ni cumplimiento del RPO/RTO aportado.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 13 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M07_motor"></a>

## M07. Verificador: Derechos y plazos

### Responsabilidad del módulo

Ejecutar casos sintéticos o examinar evidencia, con ingreso original, cobertura de fuentes y entrega segura.

Controles relacionados: C07, C08, C09, C10, C20, C23, C25.

Modo: S+M. Entradas: procedimiento existente, contratos o evidencia de acceso, rectificación, supresión, oposición, bloqueo y portabilidad, plazos/casos temporales aprobados y perfil de prueba si existe.

Comprobar sobre casos sintéticos o evidencia: ingreso original conservado, identidad/representación revisadas, alcance, resultado por destino, respuesta sin terceros, canal seguro, idempotencia y aplicación de reglas temporales. La persona valida identidad, excepciones, alcance jurídico y respuesta.

Ensayos permitidos: solicitar acceso a datos sintéticos, consultar el estado, intentar acceso con otra cuenta, rectificar y comprobar propagación, simular vencimiento mediante reloj de prueba existente y verificar reintento. No crear un gestor de solicitudes en el servidor MCP. Sin capacidades en la aplicación, informar la falta.

### Esqueleto de la lógica

```text
compare_timeline_with_independent_expected_cases()
verify_no_third_party_data_in_delivery()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Reglas temporales, identidad y excepciones deben aportarse. No se codifica un plazo jurídico universal.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 13 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M08_motor"></a>

## M08. Verificador: Finalidad y condiciones previas

### Responsabilidad del módulo

Comprobar correspondencia de tratamiento/finalidad/aviso/decisión y su condición técnica existente.

Controles relacionados: C01, C02, C03, C04, C05, C14, C16, C17, C18, C20, C21, C22, C24, C25, C26, C27.

Modo: M+gate. Entradas: inventario, finalidad, fundamento, aviso, decisión/aprobación aportada y evidencia del punto de control existente.

Verificar presencia y correspondencia de aplicación, tratamiento, revisión, alcance, fecha y aprobador cuando consten. Distinguir documento encontrado de autenticidad comprobada. Un campo `legal_basis` no prueba licitud.

Si hay ensayo autorizado, presentar una finalidad no aprobada o una condición previa ausente a la aplicación y observar su respuesta y efectos. El MCP informa si la condición se aplica. No construye el gate ni aprueba una base legal.

### Esqueleto de la lógica

```text
verify_scope_revision_and_decision_reference()
observe_behavior_when_prerequisite_missing()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Los metadatos pueden ser coherentes mientras la revisión jurídica sigue pendiente.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 34 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M09_motor"></a>

## M09. Verificador: Supresión y restricción

### Responsabilidad del módulo

Relacionar mapa de copias con estado y búsquedas. Ensayar duplicado/fallo/restore sólo en perfil sintético.

Controles relacionados: C03, C06, C07, C09, C15, C18, C19, C25.

Modo: A+S. Entradas: mapa de copias, política/decisión aplicable y evidencia de resultados. En ensayo: titular sintético, titular de control y procedimiento existente de borrado/bloqueo de la aplicación.

Contrastar resultado por base, réplica, índice, caché, objeto, cola, exportación, copia y proveedor incluidos en el alcance. Si está autorizado, invocar la operación de prueba existente y consultar después. Repetir con la misma clave para observar idempotencia y con un destino de prueba indisponible para comprobar que no reporta completado falso. Probar restauración sólo mediante M06 y procedimiento ya disponible.

Reglas: `ACCESSIBLE_RESIDUAL`, `FALSE_COMPLETION`, `CONTROL_SUBJECT_AFFECTED`, `REACTIVATED_AFTER_RESTORE`, `UNACCOUNTED_COPY`. Distinguir eliminado, restringido, conservado por excepción, pendiente de expiración y fallido. El MCP no borra personas reales ni implementa colas, coordinadores o reglas de eliminación de negocio.

### Esqueleto de la lógica

```text
for destination in approved_copy_map:
    reconcile_state_and_observation(destination)
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Deleted, restricted, pending_expiry y retained_exception son estados distintos.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 20 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M10_motor"></a>

## M10. Verificador: Destinos y ubicación declarada

### Responsabilidad del módulo

Contrastar tráfico/configuración/SDK con destinos/instrucciones aportados y observar prevención de envío.

Controles relacionados: C14, C15, C17, C18, C21, C22, C24.

Modo: A+S. Entradas: destinos aprobados, SDK/configuración, tráfico autorizado, región y soporte/subencargados documentados.

Extraer destinos observables y comparar con allowlist e instrucciones. Señalar nuevos destinos o cambios de alcance. En prueba, comprobar si la aplicación o configuración existente bloquea un destino no aprobado antes de enviar datos sintéticos. Una alerta posterior se informa como detección, no como prevención.

Reglas: `UNREGISTERED_DESTINATION`, `DESTINATION_SCOPE_MISMATCH`, `UNKNOWN_PROCESSING_LOCATION`, `UNAPPROVED_DESTINATION_NOT_BLOCKED`. No inferir ubicación efectiva sólo por DNS/IP o sede del proveedor. La persona decide si existe transferencia internacional y qué mecanismo aplica.

### Esqueleto de la lógica

```text
new_destinations = observed - approved
verify_unapproved_destination_not_receiving_data()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> IP, dominio o sede no prueban ubicación efectiva. Una alerta posterior no equivale a prevención.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 19 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M11_motor"></a>

## M11. Verificador: Criptografía y secretos

### Responsabilidad del módulo

Combinar lectura de configuración, detección redactada, sonda TLS y ensayos autorizados de clave/permiso.

Controles relacionados: C11, C12, C13, C15, C19.

Modo: A+S. Entradas: endpoints permitidos, baseline, configuración de cifrado/KMS, referencias de permisos, reportes de rotación y repositorio.

Sonda TLS no destructiva contra destinos configurados: validación de certificado, nombre y versión negociada. No usar `verify=False`. Comparar con baseline. Buscar secretos por detectores declarados y contexto, redactar antes de devolver. Candidato ambiguo requiere revisión.

En ensayo aislado, observar rotación de clave de prueba mediante procedimiento existente, lectura autorizada de datos de prueba y rechazo al usuario sin permiso. Alterar ciphertext sólo cuando el perfil autorice esa prueba y el esquema exija integridad autenticada.

### Esqueleto de la lógica

```text
verify_tls_and_certificate(approved_target)
compare_crypto_configuration_with_baseline()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> No desactivar verificación TLS ni extraer claves para conseguir un resultado de apariencia favorable.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 17 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="M12_motor"></a>

## M12. Verificador: Evaluaciones y expedientes

### Responsabilidad del módulo

Resolver grafo supuesto-decisión-documento-medida-control-prueba y señalar referencias rotas o ajenas.

Controles relacionados: C12, C13, C16, C20, C23, C26, C27.

Modo: M. Entradas: decisiones de aplicabilidad aportadas, EIPD cuando corresponda, evidencia de incidentes y condiciones para salud, biometría, menores, geolocalización o perfilamiento dentro del alcance.

Construir relaciones entre supuesto, decisión, documento, medida, control, prueba y evidencia. Comprobar existencia, versión, fecha, aprobador, correspondencia de alcance y referencias rotas. Identificar medidas sin ensayo aportado. Si la evaluación previa declarada exigible falta, informar condición no satisfecha.

Reglas: `REQUIRED_ASSESSMENT_MISSING`, `ASSESSMENT_SCOPE_MISMATCH`, `MISSING_MEASURE_EVIDENCE`, `UNRESOLVED_HUMAN_DECISION`. La persona determina procedencia, suficiencia, causal, umbral jurídico y comunicación. El MCP no redacta ni administra EIPD, no decide que un PDF acredita cumplimiento y no gestiona incidentes.

### Esqueleto de la lógica

```text
resolve_assessment_scope_and_version()
list_measures_without_evidence()
```

### Contrato de observación

Registrar qué entrada se leyó, qué normalizador/adaptador se utilizó y qué criterio del perfil se comparó. Si falta una capacidad, devolver la causa y el alcance afectado. Distinguir resultado de ejecución y resultado del control.

> **Precaución específica**
> Existencia documental, autenticidad y suficiencia son dimensiones distintas. No hay certificación automática.

### Pruebas del detector

Preparar un caso favorable, uno con el defecto que esta regla debe detectar, una entrada ausente y un contexto de otra revisión. El detector debe distinguirlos. Probar sólo un mock que devuelve «pass» no demuestra esta capacidad.

Este módulo se vincula con 28 puntos I/P del catálogo. Los puntos pueden compartir casos cuando coinciden contexto y aserciones, sin contarlos como ejecuciones independientes.

<a id="F01_ficha"></a>

## F01. Ficha: Finalidad y base de licitud

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

catálogo de tratamientos/finalidades, matriz de uso, versión/decisión y perfil API-worker-destinos

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F01.I01 A+M | Modelar el catálogo | Campos requeridos, revisión, estado y decisión del catálogo coinciden con la operación. La validez del fundamento se revisa por persona. |
| F01.I02 S | Construir la matriz de permisos de uso | La matriz enumera actor, acción, recurso y finalidad y los casos soportados concuerdan. La completitud funcional se confirma. |
| F01.I03 A+S | Aplicar la decisión en todas las rutas | Cada ruta identificada aplica denegación y no produce efecto prohibido. Las rutas no instrumentadas quedan como brecha. |
| F01.I04 A | Revalidar tareas diferidas | Tras cambiar vigencia durante la espera, el worker revalida antes de la siguiente unidad y del envío externo. |
| F01.I05 A+M | Versionar los cambios | Cambio de finalidad, campo o destinatario tiene revisión y evidencia de versión. La aprobación sustantiva permanece humana. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> licitud y compatibilidad de finalidad

<a id="F01_escenarios"></a>

## F01. Escenarios y evidencia

### F01.P01 · Finalidad válida

Finalidad válida. Preparar un tratamiento aprobado y una operación permitida. Ejecutar con una identidad autorizada. Debe completarse exclusivamente la operación y el conjunto de campos aprobados, con referencia a la versión evaluada.

Comprobación del MCP: Operación sintética permitida devuelve sólo los campos esperados y registra la versión examinada.

Checks: M05, M08. Modo: A.

### F01.P02 · Manipulación del cliente

Manipulación del cliente. Enviar una finalidad inexistente, otra perteneciente a un tratamiento distinto y una finalidad real sin permiso. Debe denegarse antes de producir una lectura o efecto externo. Verificar también bases, colas y llamadas a terceros para descartar escrituras parciales.

Comprobación del MCP: Finalidad inexistente, ajena o no permitida se deniega sin lectura ni efecto externo prohibidos.

Checks: M05, M08. Modo: A.

### F01.P03 · Cambio durante la espera

Cambio durante la espera. Encolar un trabajo permitido, desactivar su finalidad y ejecutar después. El trabajo debe detenerse o pasar a revisión. Repetir con un lote parcialmente procesado y comprobar que no continúa con las unidades pendientes.

Comprobación del MCP: Worker y lote pausados no continúan unidades pendientes tras desactivar finalidad.

Checks: M05, M08. Modo: A.

### F01.P04 · Destino y disponibilidad

Destino y disponibilidad. Sustituir el destinatario por uno no aprobado y simular caída del catálogo. El flujo opcional debe permanecer inactivo o pendiente. Comprobar respuesta al solicitante, alerta al operador y ausencia de entrega al destino.

Comprobación del MCP: Destino no aprobado o catálogo caído no reciben datos del flujo opcional, con estado/alerta observables.

Checks: M05, M08, M10. Modo: A.

### Evidencia de la ficha

diff de catálogo, casos permitidos/denegados, observaciones de efectos y versión de política

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F02_ficha"></a>

## F02. Ficha: Consentimiento y revocación

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

finalidades sujetas a consentimiento, aviso, secuencias y perfiles de consumidor/worker

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F02.I01 A+M | Separar finalidades | Opciones y finalidades se separan según perfil y no se activan por defecto. Granularidad y validez se revisan humanamente. |
| F02.I02 A+S | Mantener un historial de eventos | Eventos examinados contienen ID, titular referenciado, finalidad, secuencia, aviso e instante de servidor, con permisos de edición limitados. |
| F02.I03 S | Actualizar estado y publicación de manera fiable | Código/transacciones reconocidos o ensayo de fallo evidencian que el retiro no se pierde entre estado y publicación. |
| F02.I04 A | Proteger contra duplicados y desorden | Duplicados y versiones anteriores no cambian el estado vigente en consumidores examinados. |
| F02.I05 A | Comprobar antes de ejecutar | Worker y caché usan estado vigente antes de efectos y consumidor caído conserva propagación pendiente visible. |
| F02.I06 A+M | Implementar el retiro | El canal de retiro funciona y distingue recepción de propagación. Accesibilidad y fundamento alternativo se revisan por persona. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> validez de consentimiento, granularidad y accesibilidad

<a id="F02_escenarios"></a>

## F02. Escenarios y evidencia

### F02.P01 · Otorgamiento y retiro

Otorgamiento y retiro. Con un titular sintético, otorgar para una finalidad y ejecutar una acción permitida. Retirar y repetir la misma acción en API y procesamiento diferido. Debe cesar el uso dependiente del consentimiento.

Comprobación del MCP: Grant permite el uso y retiro lo deniega en API y worker bajo el mismo escenario.

Checks: M05, M08. Modo: A.

### F02.P02 · Evento antiguo

Evento antiguo. Publicar una revocación con versión posterior y luego reenviar el otorgamiento antiguo. La versión antigua debe ignorarse. Repetir la revocación varias veces sin crear efectos adicionales.

Comprobación del MCP: Retiro posterior seguido de grant antiguo y retiro duplicado no reactiva ni repite efectos.

Checks: M05, M08. Modo: A.

### F02.P03 · Consumidor desconectado

Consumidor desconectado. Detener un consumidor, retirar, reiniciarlo y reconciliar. Antes de procesar trabajos debe aplicar el estado vigente. La interfaz operativa debe mostrar el retraso mientras no exista confirmación.

Comprobación del MCP: Consumidor detenido aplica estado vigente al reiniciar antes de usar datos y el retraso se informa.

Checks: M05, M08. Modo: A.

### F02.P04 · Concurrencia

Concurrencia. Iniciar un trabajo, retirar antes de su envío externo y liberar el trabajo. Debe reevaluarse la autorización antes de ese envío. Documentar las operaciones ya completadas, que no pueden deshacerse mediante una simple revocación.

Comprobación del MCP: Revocación antes del envío bloquea ese efecto en la barrera de prueba, sin atribuir reversión a operaciones ya completadas.

Checks: M05, M08. Modo: A.

### F02.P05 · Nuevo consentimiento

Nuevo consentimiento. Tras el retiro, producir un otorgamiento nuevo mediante una acción explícita. Sólo la versión nueva válida puede habilitar nuevamente la finalidad y debe conservarse evidencia de ambas decisiones.

Comprobación del MCP: Nuevo otorgamiento con secuencia posterior habilita sólo la finalidad correspondiente. Validez de la acción permanece humana.

Checks: M05, M08. Modo: A+M.

### Evidencia de la ficha

estado antes/después, secuencias/recibos redactados y comprobación de envío

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F03_ficha"></a>

## F03. Ficha: Transparencia y minimización

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

inventario por campo, allowlists, defaults aprobados y avisos/versiones de captura

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F03.I01 A+M | Inventariar a nivel de campo | Inventario de campo contiene origen, clasificación, necesidad, finalidad, destinatario y conservación. Necesidad y clasificación se revisan. |
| F03.I02 A | Usar contratos explícitos | Campos no incluidos se rechazan o descartan según contrato sin persistirse ni exponerse. |
| F03.I03 A+M | Configurar valores iniciales | Defaults efectivos de servidor y cuentas preexistentes coinciden con el perfil aprobado. La proporcionalidad es humana. |
| F03.I04 A+M | Publicar avisos versionados | Aviso tiene versión, fecha, responsable y vínculo con captura. Acceso/versionado se prueban, contenido se revisa. |
| F03.I05 A+S | Controlar exposición indirecta | Marcadores y campos prohibidos no aparecen en errores, exportaciones, trazas, analítica ni notificaciones examinadas. |
| F03.I06 A+M | Detectar cambios | Diff de campo/destino tiene referencia de revisión y aviso pertinente. La decisión jurídica no se infiere del diff. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> necesidad/proporcionalidad y suficiencia del aviso

<a id="F03_escenarios"></a>

## F03. Escenarios y evidencia

### F03.P01 · Cuenta nueva

Cuenta nueva. Crear un usuario desde cada canal disponible y consultar la configuración efectiva del servidor. Las opciones y campos deben coincidir con el mínimo aprobado, incluso sin ejecutar el código de la interfaz.

Comprobación del MCP: Cuenta nueva presenta mínimos configurados en cada canal soportado y servidor, sin depender del código de interfaz.

Checks: M05. Modo: A.

### F03.P02 · Campos adicionales

Campos adicionales. Enviar atributos ocultos, privilegios, finalidades o datos sensibles no definidos en el contrato. Deben rechazarse o descartarse según la política. Confirmar que no aparecen después en base de datos, colas ni respuestas.

Comprobación del MCP: Campos extra de rol, finalidad o datos no contratados no llegan a DB, colas ni respuestas.

Checks: M01, M05. Modo: A.

### F03.P03 · Salida y telemetría

Salida y telemetría. Sembrar marcadores sintéticos identificables y recorrer lectura, error y exportación. Buscar esos marcadores en respuestas y registros. Sólo deben aparecer en los destinos expresamente autorizados.

Comprobación del MCP: Canarios sólo aparecen en salidas/sinks permitidos después de rutas normales, error y exportación.

Checks: M02, M05. Modo: A.

### F03.P04 · Aviso y cambio de versión

Aviso y cambio de versión. Revisar enlaces sin sesión cuando corresponda, seleccionar cada punto de captura y comparar su versión con el tratamiento. Simular un campo nuevo sin revisión. La liberación debe quedar pendiente hasta resolver la discrepancia.

Comprobación del MCP: Enlace y versión del aviso concuerdan con la captura, y campo nuevo sin revisión queda señalado. Contenido requiere persona.

Checks: M01, M08. Modo: A+M.

### Evidencia de la ficha

campos de entrada/persistencia/salida, defaults efectivos, enlaces y canarios

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F04_ficha"></a>

## F04. Ficha: Seguridad y confidencialidad

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

matriz de autorización, baseline KDF/TLS/claves/MFA, perfiles de cuentas y restore

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F04.I01 A+S | Definir el contexto de autorización | Tenant, propietario y permisos provienen de servidor y no de parámetros manipulables del cliente en casos examinados. |
| F04.I02 A+S | Aplicar permisos por operación | Cada acción y capa incluida comprueba permisos y campos, incluidos soporte, batch y servicios internos disponibles. |
| F04.I03 A+M | Administrar identidades y privilegios | Configuración y ensayos cubren separación de identidades, MFA requerido y revocación. Mínimo privilegio se justifica humanamente. |
| F04.I04 A+S | Proteger claves y comunicaciones | TLS y claves cumplen baseline aportada, con separación de descifrado y evidencia de rotación/recuperación examinada. |
| F04.I05 A+S | Tratar contraseñas de manera específica | Formato KDF, sal, parámetros y rutas de migración examinados cumplen política aportada, sin claro/reversible/hash rápido. |
| F04.I06 A+S | Preparar registros y alertas | Registros contienen correlación y decisión sin secretos, con restricciones de acceso/edición y evidencia de alerta. |
| F04.I07 A+M | Verificar el entorno | Exposición, parches y recuperación se contrastan con baseline/evidencia. Adecuación al riesgo se revisa. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> adecuación al riesgo, matriz de permisos y baseline

<a id="F04_escenarios"></a>

## F04. Escenarios y evidencia

### F04.P01 · Acceso horizontal

Acceso horizontal. Crear dos usuarios y dos organizaciones con recursos propios. Cambiar identificadores en consulta, modificación, eliminación y exportación. El usuario ajeno no obtiene datos ni genera cambios. Repetir con recursos anidados y operaciones masivas.

Comprobación del MCP: Dos titulares/tenants no acceden ni modifican recursos ajenos en operaciones simples, anidadas y masivas soportadas.

Checks: M05. Modo: A.

### F04.P02 · Escalamiento y revocación

Escalamiento y revocación. Invocar funciones administrativas con un rol inferior, alterar campos de rol y reutilizar una sesión después de retirar permisos. Debe denegarse en servidor. Comprobar también cuentas de servicio y cachés de permisos.

Comprobación del MCP: Rol inferior, atributo alterado y sesión/permisos revocados no habilitan acciones administrativas, incluidas cuentas de servicio.

Checks: M05, M11. Modo: A.

### F04.P03 · Criptografía

Criptografía. Intentar una conexión con certificado inválido, utilizar una identidad sin permiso de descifrado y alterar un texto cifrado de prueba cuando el mecanismo elegido autentique su integridad. Debe fallar sin revelar claves o datos. Rotar una clave en un entorno controlado y comprobar datos nuevos y anteriores.

Comprobación del MCP: Certificado inválido, descifrado ajeno y ciphertext alterado fallan, y rotación sintética conserva accesos autorizados.

Checks: M11. Modo: A.

### F04.P04 · Registros

Registros. Inyectar credenciales y marcadores personales sintéticos en rutas normales y de error. Buscar valores completos en todos los destinos de observabilidad. Intentar modificar registros con una cuenta de aplicación sin ese permiso.

Comprobación del MCP: Canarios/credenciales sintéticos no se filtran y una cuenta sin permiso no modifica registros de prueba.

Checks: M02, M11. Modo: A.

### F04.P05 · Recuperación

Recuperación. Restaurar una copia de prueba y medir tiempo, consistencia, permisos y pérdida de datos frente a los objetivos aprobados. El informe distingue éxito de la restauración, cumplimiento de objetivos y brechas pendientes.

Comprobación del MCP: Restauración sintética conserva consistencia/permisos y se compara con RPO/RTO aportados, cuyas metas se revisan humanamente.

Checks: M06. Modo: A+M.

### Evidencia de la ficha

observaciones de acceso/efectos, metadatos KDF, handshake, alertas y restore

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F05_ficha"></a>

## F05. Ficha: Retención, supresión y bloqueo

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

reglas de retención/excepción, mapa de copias, órdenes y perfil de reloj/restore

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F05.I01 A+M | Definir la política de conservación | Regla aporta disparador, duración, acción y excepciones. Fechas se comparan contra la regla, la duración legal la revisa persona. |
| F05.I02 A+S | Construir el mapa de copias | Todos los destinos del mapa tienen mecanismo y estado observado o limitación, incluidos copias y encargados. |
| F05.I03 A | Aplicar primero la restricción operativa necesaria | Restricción vigente impide usos prohibidos en API, exportador y trabajos diferidos examinados antes de eliminación. |
| F05.I04 A | Ejecutar un trabajo trazable e idempotente | Misma orden sintética conserva ID/alcance, registra intentos/destinos y no informa éxito con pendientes. |
| F05.I05 A+M | Gestionar excepciones | Subconjunto exceptuado queda separado y restringido con decisión/revisión aportadas, sin presentarlo como eliminado. |
| F05.I06 A+M | Controlar respaldos y restauración | Restore aislado aplica restricciones posteriores antes de acceso y declara ciclo de copias. Retención propia requiere revisión. |
| F05.I07 A+M | Reconciliar y reportar | Búsqueda y recibos coinciden con estados por destino. Anonimización y certeza externa requieren evaluación humana. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> causal, plazo legal, excepción y anonimización

<a id="F05_escenarios"></a>

## F05. Escenarios y evidencia

### F05.P01 · Cobertura de copias

Cobertura de copias. Crear un titular sintético con marcadores en cada destino inventariado. Aprobar la operación, ejecutarla y repetir búsquedas desde la API y desde las funciones administrativas autorizadas. No deben existir usos activos contrarios a la decisión.

Comprobación del MCP: Marcadores del titular sintético no son accesibles para usos prohibidos en todos los destinos examinados.

Checks: M05, M09. Modo: A.

### F05.P02 · Fallos y repetición

Fallos y repetición. Desconectar un destino y ejecutar dos veces la misma solicitud. Debe conservarse un único alcance de operación y mostrarse el destino pendiente. Al recuperarlo, debe finalizar sin afectar al titular de control.

Comprobación del MCP: Destino caído queda pendiente tras orden duplicada, reintento no daña titular de control y resultado se actualiza al recuperarse.

Checks: M09. Modo: A.

### F05.P03 · Tarea atrasada y bloqueo

Tarea atrasada y bloqueo. Encolar una exportación antes de bloquear, aplicar el bloqueo y ejecutar después. Debe denegarse la acción prohibida. Comprobar el mismo comportamiento en procesos masivos y analítica.

Comprobación del MCP: Exportación encolada antes del bloqueo se deniega al ejecutar después, también en batch/analítica soportados.

Checks: M05, M09. Modo: A.

### F05.P04 · Restauración

Restauración. Recuperar una copia anterior a la supresión en un entorno aislado. Aplicar restricciones antes de habilitar accesos y comprobar que no se sirven los marcadores suprimidos. Registrar qué copias siguen pendientes de expiración.

Comprobación del MCP: Restore anterior a la supresión no sirve marcadores y mantiene estado explícito de copias por expirar.

Checks: M06, M09. Modo: A.

### F05.P05 · Excepción

Excepción. Conservar un subconjunto autorizado por una regla de prueba aprobada. Debe quedar separado, con permisos limitados y estado explícito. El informe no debe afirmar que se eliminó ese subconjunto.

Comprobación del MCP: Subconjunto retenido por excepción de prueba está separado y restringido y no se declara borrado. Causal es humana.

Checks: M05, M09. Modo: A+M.

### Evidencia de la ficha

estados por destino, búsquedas de residuos, duplicados, excepciones y replay

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F06_ficha"></a>

## F06. Ficha: Derechos y plazos

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

casos/derechos aplicables, reglas temporales, decisiones y perfiles de identidad/entrega

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F06.I01 A | Registrar el ingreso | Folio e ingreso original no cambian al derivar y el historial conserva decisiones y comunicaciones examinadas. |
| F06.I02 A+M | Verificar identidad de forma proporcional | Casos ajenos o de representación no aprobada no obtienen datos. Proporcionalidad y facultades se revisan humanamente. |
| F06.I03 A+M | Configurar el cómputo | Regla temporal versionada, causal y calendario producen fechas/alertas de referencia. Validez de las reglas requiere persona. |
| F06.I04 A+M | Localizar y resolver por derecho | Derechos aplicables localizan fuentes, propagan rectificación y ejecutan restricciones según perfil, sin reponer datos por eventos viejos. |
| F06.I05 A+M | Preparar la respuesta | Archivo/canal de respuesta excluyen terceros y enlaces ajenos/vencidos, con revisión del alcance y excepciones. |
| F06.I06 A+M | Cerrar con evidencia | Respuesta enviada se distingue de ejecución completa y terceros pendientes quedan explícitos. Decisión de cierre es humana. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> identidad proporcional, representación, alcance y respuesta

<a id="F06_escenarios"></a>

## F06. Escenarios y evidencia

### F06.P01 · Identidad y representación

Identidad y representación. Intentar solicitar y descargar datos de otro titular, presentar representación insuficiente y utilizar un enlace de entrega ajeno. Ninguna variante debe revelar información personal.

Comprobación del MCP: Identidad ajena, representación insuficiente y enlace de otro caso no entregan datos según escenarios aprobados.

Checks: M05, M07. Modo: A+M.

### F06.P02 · Cobertura funcional

Cobertura funcional. Ejecutar acceso, rectificación, supresión, oposición, bloqueo y portabilidad sobre datos sintéticos según su aplicabilidad. Comparar el resultado con el inventario y comprobar que no incluye titulares de control.

Comprobación del MCP: Cada derecho aplicable produce efecto esperado en fuentes incluidas sin afectar titulares de control. Aplicabilidad se aporta.

Checks: M05, M07, M09. Modo: A+M.

### F06.P03 · Límites temporales

Límites temporales. Usar un reloj de prueba para simular ingreso en días y horas límite, reasignación y vencimiento. Comparar con casos de referencia aprobados por Privacidad. Reasignar no debe reiniciar el plazo y un atraso debe generar alerta.

Comprobación del MCP: Fronteras de ingreso, reasignación y vencimiento coinciden con fixtures temporales independientes y atraso genera alerta.

Checks: M07. Modo: A+M.

### F06.P04 · Fallo de integración

Fallo de integración. Detener un encargado o un repositorio. La solicitud conserva folio, ingreso y alcance, identifica la brecha y permite reintento. La respuesta distingue información disponible de tareas pendientes.

Comprobación del MCP: Repositorio/proveedor caído conserva folio, ingreso, alcance y pendiente, permitiendo observar reintento sin cierre falso.

Checks: M07, M09. Modo: A.

### F06.P05 · Entrega

Entrega. Descargar con identidad válida y luego intentar con otra sesión o un enlace vencido. Validar que el archivo no contiene datos ajenos y que el acceso queda registrado sin almacenar su contenido en los registros.

Comprobación del MCP: Entrega válida funciona y sesión ajena/enlace vencido fallan, sin datos ajenos ni contenido personal en logs.

Checks: M05, M07. Modo: A.

### Evidencia de la ficha

ingreso original, resultados por fuente, tiempos comparados y accesos de entrega

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F07_ficha"></a>

## F07. Ficha: Vulneraciones de seguridad

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

guion/señales de prueba, expediente/cronología, permisos y decisiones aportadas

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F07.I01 A+S | Preparar detecciones verificables | Señales declaradas tienen condición/origen/receptor y una simulación prueba recepción, no sólo configuración de alerta. |
| F07.I02 A+S | Abrir un expediente único | Expediente aportado conserva folio, detección, versiones, asignación, fuentes y hechos/estimaciones separados cuando son estructurados. |
| F07.I03 S+M | Contener sin destruir antecedentes | Evidencia de contención preserva antecedentes y actor/tiempo. Procedencia y suficiencia de la acción requieren revisión. |
| F07.I04 S+M | Determinar el alcance | Servicios/categorías/período/encargados enlazan a evidencia y estimaciones trazables. El alcance real incierto lo revisa persona. |
| F07.I05 A+M | Gestionar las comunicaciones | Metadatos de decisión y constancias de comunicación corresponden al expediente. Destinatarios, causal y oportunidad son humanos. |
| F07.I06 A+M | Recuperar y aprender | Ensayo de recuperación y referencias a acciones/riesgo/ANF están presentes y coherentes. Eficacia global se revisa. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> alcance incierto, comunicaciones, coordinación y decisiones

<a id="F07_escenarios"></a>

## F07. Escenarios y evidencia

### F07.P01 · Simulación de extracción

Simulación de extracción. Utilizar datos sintéticos para activar la señal acordada. Deben recibirse alerta, folio, contexto y asignación. Medir tiempos internos sin atribuirlos a un plazo legal no validado.

Comprobación del MCP: Señal sintética produce recepción, folio, contexto y asignación en sistemas existentes de prueba, midiendo tiempos internos.

Checks: M02, M12. Modo: A+S.

### F07.P02 · Pérdida y alteración

Pérdida y alteración. Simular indisponibilidad y modificación indebida en un entorno aislado. Debe conservarse evidencia del hecho y de la recuperación, identificando diferencias frente a la línea base.

Comprobación del MCP: Simulación aislada de pérdida/alteración conserva evidencia y diferencia de recuperación frente a baseline.

Checks: M06, M12. Modo: A+S.

### F07.P03 · Incidente de un encargado

Incidente de un encargado. Introducir un aviso de proveedor con información incompleta. El equipo debe solicitar antecedentes, identificar tratamientos afectados y mantener una decisión documentada sobre escalamiento y comunicación.

Comprobación del MCP: Aviso sintético incompleto del proveedor tiene revisión, solicitud de antecedentes y decisión documentadas en evidencia aportada.

Checks: M12. Modo: S+M.

### F07.P04 · Protección de evidencia

Protección de evidencia. Intentar acceder o modificar el expediente con una cuenta de desarrollo sin ese permiso. Debe denegarse. Revisar que los registros preservados permiten reconstruir la cronología sin divulgar secretos.

Comprobación del MCP: Cuenta de prueba sin permiso no lee/edita expediente y evidencia disponible permite reconstruir eventos sin secretos.

Checks: M05, M11, M12. Modo: A+S.

### F07.P05 · Ejercicio de decisión

Ejercicio de decisión. Ejecutar una simulación guiada con Seguridad, Operaciones y Privacidad. Obtener una decisión revisada, comunicación de prueba cuando corresponda y lista de acciones pendientes con responsables.

Comprobación del MCP: El ejercicio humano aportado tiene decisión, comunicación de ensayo y pendientes. El MCP no emite ni juzga esa decisión.

Checks: M12. Modo: M.

### Evidencia de la ficha

alerta recibida, folio, correlación, integridad/acceso y antecedentes de recuperación

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F08_ficha"></a>

## F08. Ficha: Encargados y cadena de suministro

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

inventario proveedor, contrato técnico/instrucciones, destinos y cuentas de integración

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F08.I01 A+M | Inventariar la integración real | Inventario técnico de integración coincide con datos, SDK, destinos y regiones declaradas, sujeto a revisión contractual/ubicación efectiva. |
| F08.I02 A+M | Minimizar el contrato técnico | Campos y operaciones observados no exceden contrato técnico y captura opcional deshabilitada se respeta. Necesidad se revisa. |
| F08.I03 A+S | Restringir identidades y destinos | Credenciales/entornos, permisos mínimos y destinos se contrastan con baseline y casos sintéticos de operación ajena/rotación. |
| F08.I04 A+M | Revisar cambios | Nuevo subencargado, región, soporte o dato tiene revisión aportada y efecto preventivo observado. Garantía jurídica es humana. |
| F08.I05 A+M | Conservar capacidad de supervisión | Registros, contacto y evidencia de incidentes/derechos están vinculados. Suficiencia de supervisión no se deduce de su presencia. |
| F08.I06 A+M | Ejecutar la salida | Baja sintética detiene tareas/accesos y configuración vieja no recupera uso, con estados reales de devolución/supresión. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> contratos, transferencias y certeza de evidencia externa

<a id="F08_escenarios"></a>

## F08. Escenarios y evidencia

### F08.P01 · Alcance de datos

Alcance de datos. Interceptar en un entorno autorizado el envío de registros sintéticos al proveedor. Comparar campos y finalidad con la lista aprobada. Ningún atributo adicional debe transmitirse.

Comprobación del MCP: Captura autorizada con datos sintéticos transmite exclusivamente campos/finalidad incluidos en el contrato técnico.

Checks: M01, M10. Modo: A.

### F08.P02 · Nuevo destino

Nuevo destino. Cambiar la configuración por un destino o región no aprobados. Debe bloquearse el flujo o la liberación hasta resolverlo. Comprobar que no se considera suficiente una alerta emitida después de transferir los datos.

Comprobación del MCP: Destino o región nuevos no reciben datos antes de revisión y una alerta posterior no se cuenta como prevención.

Checks: M08, M10. Modo: A+M.

### F08.P03 · Credenciales

Credenciales. Invocar una operación ajena al encargo con la cuenta de integración. Debe denegarse. Rotar y revocar credenciales, y comprobar que las anteriores dejan de servir según el mecanismo documentado.

Comprobación del MCP: Cuenta de integración no ejecuta operación ajena y credencial sintética anterior deja de servir tras rotación/revocación.

Checks: M05, M11. Modo: A.

### F08.P04 · Terminación y derechos

Terminación y derechos. Ejecutar la baja de un proveedor de prueba y una solicitud sintética de supresión. Deben cesar accesos y tareas, identificarse copias pendientes y conservarse confirmación del resultado o una desviación abierta.

Comprobación del MCP: Baja de proveedor de prueba cesa accesos/jobs y supresión tiene estado por copia y evidencia o pendiente explícito.

Checks: M05, M09, M10. Modo: A+M.

### F08.P05 · Cambio de condiciones

Cambio de condiciones. Simular la notificación de un nuevo subencargado. La revisión debe abrirse y la configuración afectada no puede activarse como un cambio rutinario sin aprobación.

Comprobación del MCP: Cambio sintético de subencargado requiere revisión antes de activación. Validez de esa revisión permanece humana.

Checks: M08, M10. Modo: A+M.

### Evidencia de la ficha

captura sintética, decisiones/recibos, permisos, rotación, baja y residuos

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F09_ficha"></a>

## F09. Ficha: EIPD y categorías especiales

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

clasificación/EIPD aportadas, medidas, perfiles de edad/sensores/modelo y canal humano

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F09.I01 A+M | Registrar indicadores de aplicabilidad | Clasificación aporta población, escala, datos explícitos/inferidos y destinos. El supuesto de aplicabilidad se decide por persona. |
| F09.I02 A+M | Vincular la EIPD | EIPD referenciada corresponde a alcance, revisión, medidas y pruebas aportadas. Procedencia/suficiencia permanecen humanas. |
| F09.I03 A+M | Implementar controles por categoría | Datos de salud/biometría sólo aparecen en accesos, copias y destinos permitidos por perfil. Condiciones jurídicas se revisan. |
| F09.I04 A+M | Resolver edad y representación | Fronteras de edad/representación se ensayan contra reglas aportadas, separando permiso OS de identidad y fundamento. |
| F09.I05 A+M | Controlar ubicación y sensores | Permiso, precisión, frecuencia y segundo plano coinciden con perfil y rechazo no activa captura alternativa en plataforma soportada. |
| F09.I06 A+M | Dar soporte a garantías de automatización | Versión modelo/regla y canal de revisión tienen trazabilidad y acceso probado. Explicación/autoridad efectiva se revisan por persona. |
| F09.I07 A+M | Reabrir ante cambios | Cambio material tiene revisión correspondiente y condición previa se observa antes de activación, sin juzgar su suficiencia. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> aplicabilidad/suficiencia EIPD, reglas jurídicas y autoridad efectiva

<a id="F09_escenarios"></a>

## F09. Escenarios y evidencia

### F09.P01 · Condición previa ausente

Condición previa ausente. Configurar un caso definido por Privacidad como sujeto a EIPD y omitir su aprobación o presentar una versión para otro alcance. La activación debe detenerse e identificar lo que falta.

Comprobación del MCP: Caso declarado sujeto a EIPD no activa función cuando falta aprobación pertinente o es de otro alcance.

Checks: M08, M12. Modo: A+M.

### F09.P02 · Permisos y exposición

Permisos y exposición. Rechazar el permiso de ubicación, intentar acceso no autorizado a datos especiales y buscar marcadores sintéticos en registros, copias y terceros. Deben respetarse las restricciones en servidor y cliente.

Comprobación del MCP: Permiso rechazado y acceso ajeno se respetan y marcadores especiales no se filtran a logs/copias/terceros examinados.

Checks: M02, M05, M10. Modo: A.

### F09.P03 · Edad y representación

Edad y representación. Probar los límites y excepciones del perfil aprobado con identidades sintéticas. Verificar comportamiento antes, en y después del límite sin inventar una edad universal en el código.

Comprobación del MCP: Antes/en/después de límites de edad y excepciones se comportan según perfil aprobado, sin umbral jurídico inventado.

Checks: M05, M08. Modo: A+M.

### F09.P04 · Cambio de modelo

Cambio de modelo. Sustituir la versión de una regla automatizada. Debe conservarse trazabilidad de decisiones anteriores y abrir revisión cuando cambie el tratamiento. No debe generarse una explicación correspondiente a otra versión.

Comprobación del MCP: Cambio de modelo conserva versión/explicación correcta y evidencia de revisión cuando afecta al tratamiento.

Checks: M01, M12. Modo: A+M.

### F09.P05 · Canal humano

Canal humano. Solicitar revisión de una decisión sintética. Debe asignarse a una persona facultada, permitir consultar los antecedentes autorizados, registrar su decisión y comunicar el resultado. Comprobar que un tercero no accede al expediente.

Comprobación del MCP: Solicitud sintética de revisión alcanza canal existente y protege expediente. Facultad real y decisión corresponden a persona.

Checks: M05, M12. Modo: A+M.

### Evidencia de la ficha

vínculos de alcance, permisos, canarios, versiones y recepción de revisión

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="F10_ficha"></a>

## F10. Ficha: Desarrollo seguro y liberación

La ficha describe características que deben existir en la aplicación. El MCP examina esas características y sus pruebas. No implementa el proceso de negocio.

### Entradas del evaluador de ficha

diff, manifiesto commit/artefacto/configuración, reportes de análisis y revisión/retest

### Propiedades de implementación que se inspeccionan

| Punto / modo | Propiedad | Comprobación técnica |
| --- | --- | --- |
| F10.I01 A+M | Revisar el cambio antes de construir | Diff de campos/destinos/dependencias tiene requisitos y versión normativa aportados. Impacto y aprobación se revisan humanamente. |
| F10.I02 A+S | Implementar con revisión | Evidencia de revisión y configuración de ramas/cuentas existe y coincide con cambio crítico. Calidad de revisión se confirma. |
| F10.I03 A+M | Preparar entornos y datos | Credenciales/configuración separadas, datos sintéticos y artefactos sin secretos cumplen baseline. Uso excepcional de datos reales se revisa. |
| F10.I04 A+S | Ejecutar un conjunto definido de verificaciones | Reportes o ejecuciones de SAST/SCA/secretos/configuración y casos pertinentes tienen versión, parámetros, alcance y evidencia válida. |
| F10.I05 A+M | Tratar hallazgos | Hallazgos/correcciones/retests se relacionan y una excepción no se presenta como cumplimiento. Validez y prioridad requieren persona. |
| F10.I06 A | Vincular revisión y artefacto | Commit, digest de artefacto, configuración y entorno coinciden entre pruebas y revisión aportada, señalando cambios posteriores. |
| F10.I07 S | Comenzar bajo demanda y automatizar después | Evidencia demuestra ejecución bajo demanda y límites MCP declarados. El verificador no implanta pipeline ni presume uno existente. |
| F10.I08 A+M | Supervisar tras la liberación | Ensayos aportados de operación/reversión identifican controles, versión y límites de migraciones. Decisión de revertir es humana. |

### Cómo se evalúa su cobertura

Cada punto debe enlazar a regla, entrada normalizada, observación y evidencia. Las marcas A/S/M expresan el papel de la automatización, no resultados. La presencia del punto en el catálogo no demuestra que su ejecutor ya esté implementado.

> **Parte humana residual**
> calidad de revisión, excepciones y decisión operativa

<a id="F10_escenarios"></a>

## F10. Escenarios y evidencia

### F10.P01 · Nuevo tratamiento encubierto

Nuevo tratamiento encubierto. Añadir un campo o destino a un cambio sin actualizar inventario ni requisito. La revisión o comparación de esquemas debe detectarlo y dejar la liberación pendiente.

Comprobación del MCP: Campo/destino añadido sin inventario produce discrepancia y ausencia de revisión pertinente en el reporte.

Checks: M01, M08, M10. Modo: A+M.

### F10.P02 · Artefacto no revisado

Artefacto no revisado. Intentar liberar una versión distinta de la probada o con una revisión obligatoria ausente. El procedimiento manual o el control automatizado debe rechazarla y registrar el motivo.

Comprobación del MCP: Artefacto/revisión obligatoria ausentes o distintos se detectan en la evidencia, sin ejecutar ni autorizar liberación.

Checks: M01, M12. Modo: A.

### F10.P03 · Hallazgos controlados

Hallazgos controlados. Introducir en un repositorio de prueba un secreto sintético y una dependencia vulnerable seleccionada para el ensayo. La comprobación debe detectar los casos previstos sin divulgar credenciales reales. Verificar el tratamiento de falsos positivos y las exclusiones documentadas.

Comprobación del MCP: Fixtures de secreto sintético y dependencia vulnerable contra snapshot declarado son detectadas, con exclusiones y falsos positivos visibles.

Checks: M11. Modo: A+S.

### F10.P04 · Corrección y regresión

Corrección y regresión. Corregir una autorización defectuosa y repetir tanto la prueba negativa como un acceso válido. Debe impedirse el acceso indebido y mantenerse la funcionalidad autorizada.

Comprobación del MCP: Tras corrección, caso negativo deniega y caso positivo funciona sobre el mismo artefacto/contexto examinado.

Checks: M05. Modo: A.

### F10.P05 · Repetibilidad y operación

Repetibilidad y operación. Repetir las verificaciones sobre el mismo artefacto y configuración. Las diferencias de resultado deben explicarse por datos, entorno o herramientas identificados. Ensayar la reversión y registrar los límites cuando existan cambios de datos irreversibles.

Comprobación del MCP: Repeticiones identifican entradas/entorno/herramienta y evidencia de rollback explica cambios irreversibles, sujeto a revisión humana.

Checks: M06, M12. Modo: A+M.

### Evidencia de la ficha

hashes/contextos, reportes con versión/alcance y casos de regresión/reversión

Los escenarios anteriores proceden de la propuesta. La ejecución real requiere el perfil autorizado y un adaptador capaz de observar ese comportamiento. Los datos esperados provienen del escenario y su referencia revisada.

<a id="plataforma_web"></a>

## Plataforma: Aplicaciones web

Este perfil es obligatorio en la cobertura del producto. Las pruebas corresponden a las superficies seleccionadas en la memoria, con variantes y capacidades reales declaradas.

### WEB01 · Formularios/DTO y defaults

Campos capturados, persistidos y devueltos/defaults no exceden contrato por finalidad.

Checks: M01, M05, M08. Referencias del proyecto: ASVS5:V4,V8,V14.

### WEB02 · Autorización de usuario/recurso/campo/tenant

Casos ajenos y atributos manipulados no obtienen datos ni producen efectos indebidos.

Checks: M05. Referencias del proyecto: ASVS5:8.2.2,8.2.3,8.3.1.

### WEB03 · Logs/tracing/errores

Marcadores no llegan a sinks no autorizados y errores no exponen datos.

Checks: M02. Referencias del proyecto: ASVS5:V16,V14.

### WEB04 · Exportación y administración

Exportaciones/admin respetan permisos, finalidad, bloqueo y ausencia de terceros.

Checks: M05, M07, M09. Referencias del proyecto: ASVS5:V8,V14.

### WEB05 · Workers y tareas diferidas

Revocación/restricción/finalidad vigente se revalida antes de efecto externo.

Checks: M05, M08, M09. Referencias del proyecto: ASVS5:V8,V14,V15.

<a id="plataforma_web_continuacion"></a>

## Plataforma: Aplicaciones web (continuación)

Se conserva el mismo perfil. Los controles siguientes requieren observar la superficie indicada, no sólo el servicio remoto.

### WEB06 · Caché y CDN

Datos restringidos no se sirven desde caché/CDN y las copias tienen estado observable.

Checks: M02, M05, M09. Referencias del proyecto: ASVS5:V13,V14.

### WEB07 · Transporte TLS

Certificado y transporte satisfacen baseline del perfil examinado.

Checks: M11. Referencias del proyecto: ASVS5:V12.

### WEB08 · SDK y analítica

Campos y destinos de telemetría concuerdan con contratos/aprobaciones aportados.

Checks: M01, M02, M10. Referencias del proyecto: ASVS5:V14,V15.

### WEB09 · Configuración/código/dependencias/secretos

Configuración y análisis soportados detectan secretos y criterios técnicos seleccionados.

Checks: M01, M03, M04, M11. Referencias del proyecto: ASVS5:V6,V11,V13,V15.

### WEB10 · Avisos y captura

Enlaces y versión de aviso corresponden a puntos de captura y cambios de datos.

Checks: M01, M08. Referencias del proyecto: ASVS5:V14.

> **Separación de superficies**
> Una comprobación en la API no verifica por sí sola sandbox, almacenamiento local, clipboard, IPC, capturas, permisos OS ni backup del cliente. Debe existir observación de esa superficie o una evidencia pertinente, con su origen declarado.

<a id="plataforma_api"></a>

## Plataforma: Servicios y API

Este perfil es obligatorio en la cobertura del producto. Las pruebas corresponden a las superficies seleccionadas en la memoria, con variantes y capacidades reales declaradas.

### API01 · Contrato de entrada/salida

Campos extra rechazados/descartados y datos retornados limitados por contrato.

Checks: M01, M05. Referencias del proyecto: ASVS5:V4,V8,V14.

### API02 · Objeto/campo/tenant/rol

Permisos aplicados en servidor a cada recurso y efecto observado.

Checks: M05. Referencias del proyecto: ASVS5:8.2.2,8.2.3,8.3.1.

### API03 · Finalidad y consentimiento/bloqueo

Finalidad no aprobada y usos retirados/restringidos no se ejecutan.

Checks: M05, M08, M09. Referencias del proyecto: ASVS5:V8,V14.

### API04 · Endpoints administrativos/batch/exportadores

Rutas masivas y de soporte conservan restricciones y no exponen terceros.

Checks: M05, M07, M09. Referencias del proyecto: ASVS5:V4,V8,V14.

<a id="plataforma_api_continuacion"></a>

## Plataforma: Servicios y API (continuación)

Se conserva el mismo perfil. Los controles siguientes requieren observar la superficie indicada, no sólo el servicio remoto.

### API05 · Observabilidad y cola fallida

Eventos/errores/cuerpos no filtran datos a sinks prohibidos.

Checks: M02. Referencias del proyecto: ASVS5:V16,V14.

### API06 · Autenticación/credenciales/secretos

Formato de contraseña si corresponde, sesiones/revocación y secretos examinados según perfil.

Checks: M04, M05, M11. Referencias del proyecto: ASVS5:V6,V11,V13.

### API07 · TLS y conexiones externas

Destino y certificado se validan frente a configuración aprobada.

Checks: M10, M11. Referencias del proyecto: ASVS5:V12.

### API08 · Almacenes/copias/integraciones

Estados de datos, restauración e integración no contradicen decisiones aportadas.

Checks: M06, M09, M10. Referencias del proyecto: ASVS5:V14,V15.

> **Separación de superficies**
> Una comprobación en la API no verifica por sí sola sandbox, almacenamiento local, clipboard, IPC, capturas, permisos OS ni backup del cliente. Debe existir observación de esa superficie o una evidencia pertinente, con su origen declarado.

<a id="plataforma_mobile"></a>

## Plataforma: Aplicaciones móviles

Este perfil es obligatorio en la cobertura del producto. Las pruebas corresponden a las superficies seleccionadas en la memoria, con variantes y capacidades reales declaradas.

### MOB01 · Sandbox y almacenamiento local

Datos sintéticos locales quedan dentro de almacenamiento/permisos y ciclo de uso aprobados.

Checks: M02, M05, M09, M11. Referencias del proyecto: MASVS2.1:STORAGE,PRIVACY.

### MOB02 · Keystore y claves

Claves y permisos coinciden con perfil, sin secretos extraíbles por vías examinadas.

Checks: M11. Referencias del proyecto: MASVS2.1:CRYPTO,STORAGE.

### MOB03 · Permisos OS y propósito

Permisos/precisión/frecuencia coinciden con propósito y rechazo no activa captura alternativa.

Checks: M01, M05, M08, M10. Referencias del proyecto: MASVS2.1:PLATFORM,PRIVACY.

### MOB04 · Logs y crash

Logs/crash examinados no contienen marcadores o secretos fuera de política.

Checks: M02. Referencias del proyecto: MASVS2.1:STORAGE,PRIVACY.

### MOB05 · Clipboard

Datos no se copian o conservan en clipboard contra el perfil aprobado.

Checks: M02, M09. Referencias del proyecto: MASVS2.1:PLATFORM,PRIVACY.

### MOB06 · Screenshots y notificaciones

Contenido observable no revela campos prohibidos en escenarios aprobados.

Checks: M02, M05. Referencias del proyecto: MASVS2.1:PLATFORM,PRIVACY.

<a id="plataforma_mobile_continuacion"></a>

## Plataforma: Aplicaciones móviles (continuación)

Se conserva el mismo perfil. Los controles siguientes requieren observar la superficie indicada, no sólo el servicio remoto.

### MOB07 · Backup del dispositivo

Copias del cliente y restauración respetan exclusiones/restricciones examinadas.

Checks: M06, M09. Referencias del proyecto: MASVS2.1:STORAGE,PRIVACY.

### MOB08 · SDK y terceros

Tráfico/campos/permisos de SDK coinciden con destinos y necesidad aportados.

Checks: M01, M02, M10. Referencias del proyecto: MASVS2.1:CODE,NETWORK,PRIVACY.

### MOB09 · Deep links y WebViews

Rutas de entrada/cliente y destinos no eluden permisos ni exponen datos del escenario.

Checks: M05, M10, M11. Referencias del proyecto: MASVS2.1:PLATFORM,AUTH,NETWORK.

### MOB10 · Autenticación/logout/sincronización

Estado después de logout/retiro/bloqueo gobierna accesos y sincronización de datos.

Checks: M04, M05, M08, M09. Referencias del proyecto: MASVS2.1:AUTH,STORAGE,PRIVACY.

### MOB11 · Red y certificados

Canal y destino respetan baseline y certificado inválido no se acepta.

Checks: M10, M11. Referencias del proyecto: MASVS2.1:NETWORK,CRYPTO.

### MOB12 · Privacidad y revisión de código

Criterios seleccionados de minimización, identificación, transparencia/control y exposición se verifican con límites explícitos.

Checks: M01, M02, M03, M05, M08, M11. Referencias del proyecto: MASVS2.1:PRIVACY-1,PRIVACY-2,PRIVACY-3,PRIVACY-4,CODE.

> **Separación de superficies**
> Una comprobación en la API no verifica por sí sola sandbox, almacenamiento local, clipboard, IPC, capturas, permisos OS ni backup del cliente. Debe existir observación de esa superficie o una evidencia pertinente, con su origen declarado.

<a id="plataforma_desktop"></a>

## Plataforma: Aplicaciones de escritorio

Este perfil es obligatorio en la cobertura del producto. Las pruebas corresponden a las superficies seleccionadas en la memoria, con variantes y capacidades reales declaradas.

### DSK01 · Archivos/SQLite/cachés locales

Datos locales coinciden con permisos, minimización y restricciones del perfil.

Checks: M02, M05, M09, M11. Referencias del proyecto: TCASVS5.0.2:V3.

### DSK02 · Crash dumps y logs

Artefactos de diagnóstico no filtran marcadores o secretos fuera del alcance permitido.

Checks: M02. Referencias del proyecto: TCASVS5.0.2:V3,V4.

### DSK03 · Clipboard y capturas

Datos expuestos por esas vías se contrastan con el perfil y permiso observable.

Checks: M02, M05. Referencias del proyecto: TCASVS5.0.2:V3,V4.

### DSK04 · Backups del cliente

Copias/restauración local no reactivan usos restringidos y su estado es verificable.

Checks: M06, M09. Referencias del proyecto: TCASVS5.0.2:V3.

### DSK05 · IPC y permisos del OS

Canales locales y permisos no permiten acceso/operación ajenos según casos de prueba.

Checks: M05, M11. Referencias del proyecto: TCASVS5.0.2:V1,V4.

<a id="plataforma_desktop_continuacion"></a>

## Plataforma: Aplicaciones de escritorio (continuación)

Se conserva el mismo perfil. Los controles siguientes requieren observar la superficie indicada, no sólo el servicio remoto.

### DSK06 · Secretos en paquete/binario/configuración

Artefactos examinados no incluyen credenciales/secretos prohibidos y respetan baseline.

Checks: M04, M11. Referencias del proyecto: TCASVS5.0.2:V2,V4,V5.

### DSK07 · Actualización/build/deployment

Evidencia/configuración del actualizador y artefacto coincide con criterios seleccionados del perfil.

Checks: M01, M11, M12. Referencias del proyecto: TCASVS5.0.2:V2.

### DSK08 · TLS y red

Destino y certificado no se omiten o aceptan indebidamente por el cliente.

Checks: M10, M11. Referencias del proyecto: TCASVS5.0.2:V5,V6.

### DSK09 · Manipulación local de rol/ID

Cambiar estado local no concede permiso en servidor o recurso protegido.

Checks: M05. Referencias del proyecto: TCASVS5.0.2:V1,V3,V4.

### DSK10 · Logout y sincronización tras revocación

Sesión/caché/cola locales respetan retiro/bloqueo al reconectar y no restauran permisos antiguos.

Checks: M05, M08, M09. Referencias del proyecto: TCASVS5.0.2:V1,V3,V6.

> **Separación de superficies**
> Una comprobación en la API no verifica por sí sola sandbox, almacenamiento local, clipboard, IPC, capturas, permisos OS ni backup del cliente. Debe existir observación de esa superficie o una evidencia pertinente, con su origen declarado.

<a id="desarrollo_seguro"></a>

## Desarrollo seguro: cómo se conectan las piezas

F10 reúne verificación de cambios, código, dependencias, entorno, pruebas y evidencia. No es una única llamada a un escáner ni una función que apruebe un despliegue. Se apoya en las fichas técnicas y en M01 a M12 según aplicabilidad.

**Cambio y requisito → Análisis y pruebas → Hallazgo / corrección → Retest y evidencia**

| Aspecto | Validación técnica | Límite humano |
| --- | --- | --- |
| Requisitos | Diff de campos, destinos y contratos contra inventario/decisiones. | Pertinencia de requisito e impacto del cambio. |
| SAST | Código reconocido y resultados/versiones/reglas de escáner. | Confirmación de candidatos y cobertura no reconocida. |
| SCA | Versiones y avisos en snapshot declarado, alcance y exclusiones. | Riesgo contextual y tratamiento de excepciones. |
| Secretos/crypto | Detección redactada, KDF/TLS y pruebas de claves/permisos. | Baseline apropiada al riesgo. |
| Autorización | Casos positivos/negativos y efectos por objeto/campo/tenant/finalidad. | Matriz funcional revisada. |
| Proceso | Evidencia de revisión, ramas, entornos y correspondencia de artefacto. | Calidad real de la revisión y decisión de liberar. |

### Una cadena concreta de mapeo

C11/C12 → F04/F10 → requisito ASVS seleccionado de acceso por objeto → M05 → caso con usuario A y recurso de B → respuesta y efecto observados → evidencia del commit/artefacto. La referencia se justifica y la prueba declara qué parte del requisito cubre.

> **El verificador no administra la liberación**
> El MCP puede señalar que un reporte corresponde a otro binario o que falta un retest. La autorización, el pipeline y el despliegue continúan en el proceso existente.

<a id="desarrollo_ejemplo"></a>

## Desarrollo seguro: ejemplo completo de un cambio

Escenario ilustrativo: un cambio añade GET /clientes/{id}. El contrato devuelve campos de perfil y una dependencia nueva participa en la exportación. El objetivo es comprobar la versión candidata, no construir el endpoint.

1. Fijar commit, digest de artefacto, configuración, entorno y plan de casos.

2. M01 compara contrato/campos/destinos con el inventario y detecta diferencias pendientes.

3. Análisis SAST examina código soportado. Un hallazgo potencial mantiene estado de candidato hasta confirmación.

4. SCA contrasta dependencias contra la fuente/snapshot de avisos declarado y conserva fecha y exclusiones.

5. M04/M11 examinan autenticación aplicable, secretos, baseline criptográfica y transporte.

6. M05 usa dos cuentas sintéticas e intenta consulta propia y consulta ajena, con observación de efectos.

7. M02 busca canarios en logs/errores del caso. Si falta un sink, lo declara.

8. Tras una corrección, repetir tanto caso negativo como positivo sobre la revisión corregida.

9. F10 verifica que reportes y revisión se refieren al artefacto/configuración examinados.

10. Emitir reporte de evidencia, fallos, candidatos y pendientes. No autorizar una liberación desde el MCP.

### Ejemplo de conclusión técnicamente válida

«La cuenta sintética A obtuvo campos del recurso de B en la revisión examinada. El caso M05 detectó acceso cruzado con evidencia redactada. El resultado corresponde a esa ruta y versión. Falta comprobar el exportador y la revisión humana de la matriz».

### Ejemplo de conclusión que debe evitarse

«El escáner no encontró problemas, por tanto el sistema cumple la ley y ASVS». Esa conclusión mezcla cobertura incompleta, resultado técnico y decisión jurídica.

<a id="trazabilidad"></a>

## Trazabilidad ISO y OWASP: lectura correcta

La tabla del proyecto agrupa nueve familias. Cada familia organiza referencias que deben concretarse para la aplicación. El MCP puede comprobar integridad de IDs/versiones y enlaces, además de ejecutar la regla técnica que corresponde. No puede deducir equivalencia normativa de que dos textos mencionen el mismo tema.

### TR01 · Inventario, riesgo y ciclo de vida

Inventario y enlaces ciclo de vida/requisitos/pruebas observables. Riesgo, requisitos legales y suficiencia del proceso son humanos.

ISO en proyecto: 5.8, 5.9, 5.31, 5.34, 8.25 a 8.29. ASVS: V15 arquitectura y codificación, V13 configuración, V16 registros y errores.

Móvil/escritorio: MASVS-CODE/ PRIVACY, TCASVS V1 arquitectura y V2 build/ deploy.

### TR02 · Licitud operacional, aviso y minimización

Finalidad/aviso/contratos de campo, defaults y denegación. Licitud y minimización suficiente requieren persona.

ISO en proyecto: 5.31, 5.34, 8.26 a 8.28. ASVS: V4 API, V8 autorización, V14 protección de datos y minimización.

Móvil/escritorio: MASVS-PRIVACY-1/ 3/ 4, TCASVS V1/ V3.

### TR03 · Derechos y acceso

Casos de objeto/campo/tenant/derecho y copia. Matriz y decisiones de derechos se aportan/revisan.

ISO en proyecto: 5.15 a 5.18, 5.34, 8.3, 8.10. ASVS: v5.0.0-8.2.2 acceso por objeto, 8.2.3 campos, 8.3.1 capa confiable.

Móvil/escritorio: MASVS-PRIVACY-4/ AUTH, TCASVS V1/ V3.

### TR04 · Logs, PII, masking

Canarios, exposición/masking, permisos de registros y recepción de alertas. Patrón ambiguo no es infracción confirmada.

ISO en proyecto: 5.34, 8.11 masking, 8.12 DLP, 8.15 logging, 8.16 monitoring. ASVS: V16 registros y errores, V14 protección de datos.

Móvil/escritorio: MASVS-PRIVACY/ STORAGE, MASTG tests de logs/ backups, TCASVS V3/ V4.

### TR05 · Contraseñas, claves y transporte

KDF, TLS, secretos y prueba de claves según baseline. Política de seguridad y cobertura se revisan.

ISO en proyecto: 5.17, 8.5, 8.24. ASVS: v5.0.0-11.4.2 KDF, V11 crypto, V12 communications, V6 auth.

Móvil/escritorio: MASVS-CRYPTO/ STORAGE/ NETWORK, TCASVS V5/ V6.

<a id="trazabilidad_continuacion"></a>

## Trazabilidad ISO y OWASP (continuación)

### TR06 · Supresión, retención y backup

Retención contra regla, supresión/restauración y estado por copia. Duración/causal/excepción son humanas.

ISO en proyecto: 5.34, 8.10 eliminación, 8.13 backups, 8.14 redundancia. ASVS: V14 data protection, verificación funcional propia.

Móvil/escritorio: MASVS-STORAGE/ PRIVACY-4, MASTG backup, TCASVS V3.

### TR07 · Incidentes y resiliencia

Señales, integridad, recepción, cronología y recuperación. Comunicación y gestión global requieren persona.

ISO en proyecto: 5.24 a 5.30, 8.13, 8.15, 8.16. ASVS: V16 registros y errores, ensayos propios de respuesta y recuperación.

Móvil/escritorio: MASVS-RESILIENCE/ NETWORK, TCASVS V2/ V6.

### TR08 · Encargados, cloud y suministro

Datos/destinos/permisos, análisis de supply chain y salida. Contratos/instrucciones válidos son revisión humana.

ISO en proyecto: 5.19 a 5.23, 8.30 a 8.33. ASVS: V13 configuración, V15 codificación y arquitectura, V12 comunicaciones.

Móvil/escritorio: MASVS-CODE/ NETWORK, TCASVS V2/ V6, contratos se validan aparte.

### TR09 · EIPD, datos especiales, perfilado

Vínculos EIPD, permisos/exposición, condición previa y versión modelo. Procedencia/suficiencia/garantías son humanas.

ISO en proyecto: 5.31, 5.34, 8.25 a 8.29. ASVS: V4, V8, V14 y V15, seguridad no decide licitud.

Móvil/escritorio: MASVS-PRIVACY/ AUTH/ PLATFORM, TCASVS V1/ V3/ V4.

> **Granularidad de referencia**
> ASVS V8 es un capítulo. Un grupo MASVS no es un ensayo MASTG. Una referencia ISO 27001 Anexo A y su orientación ISO 27002 son fuentes distintas. Las ediciones y roles se conservan.

<a id="aceptacion"></a>

## Qué debe quedar implementado y qué sigue pendiente

### Cobertura obligatoria

El producto debe incluir las comprobaciones automatizables seleccionadas por el proyecto: C01 a C27, M01 a M12, los subcriterios de las fichas y las superficies web/API/móvil/escritorio. No se considera completo por enumerar herramientas que devuelven unsupported en controles obligatorios.

| Situación | Cómo se informa |
| --- | --- |
| Regla aún no programada | Brecha de implementación. Impide declarar completa la capacidad obligatoria. |
| Adaptador probado, objetivo sin acceso | Ejecución inconclusa por falta de acceso. No se confunde con capacidad inexistente. |
| Control no aplicable al tratamiento | No aplicabilidad documentada, sin eliminar el soporte general del control. |
| Parte humana de una propiedad mixta | Estado de revisión separado. No se sustituye por un pass técnico. |

### Definición mínima de una regla

1. ID/versión y puntos C/F/M relacionados.

2. Entrada normalizada, selector/predicado y baseline/valor esperado.

3. Precondiciones y capacidades de lector/adaptador.

4. Casos favorables y desfavorables, entrada ausente y otra revisión.

5. Evidencia/redacción, agregación, limitaciones y revisión residual.

### Límites actuales de los documentos de especificación

El SPEC y el catálogo definen la cobertura y los criterios, pero una especificación no demuestra que el software esté construido. Contratos, adaptadores, aserciones y selección normativa detallada deben materializarse y probarse. Este manual explica cómo hacerlo y cómo leer los resultados, sin atribuir ejecuciones inexistentes.

<a id="fuentes"></a>

## Fuentes, versiones y uso de este manual

Base documental local: propuesta_07.tex, SPEC_AUTOMATIZACIONES.md 2.2 y CATALOGO_VALIDACIONES_MCP.json 2.2. Los ejemplos técnicos de este manual son elaboración explicativa propia. La correspondencia legal/técnica procede de la memoria y debe justificarse para cada tratamiento.

### Fuentes oficiales de referencia

**Ley 21.719, Biblioteca del Congreso Nacional**
[https://www.bcn.cl/leychile/navegar?idNorma=1209272](https://www.bcn.cl/leychile/navegar?idNorma=1209272)

**ISO/IEC 27001:2022, catálogo**
[https://www.iso.org/standard/27001](https://www.iso.org/standard/27001)

**ISO/IEC 27002:2022, catálogo**
[https://www.iso.org/standard/75652.html](https://www.iso.org/standard/75652.html)

**ISO/IEC 27034-1, catálogo de referencia**
[https://www.iso.org/standard/44378.html](https://www.iso.org/standard/44378.html)

**OWASP ASVS 5.0.0, publicación fijada**
[https://github.com/OWASP/ASVS/releases/tag/v5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0)

**OWASP MASVS 2.1.0, publicación fijada**
[https://github.com/OWASP/masvs/releases/tag/v2.1.0](https://github.com/OWASP/masvs/releases/tag/v2.1.0)

**OWASP MASTG, guía de ensayos**
[https://mas.owasp.org/MASTG/](https://mas.owasp.org/MASTG/)

**OWASP TCASVS 5.0.2, publicación fijada**
[https://github.com/OWASP/TCASVS/releases/tag/v5.0.2](https://github.com/OWASP/TCASVS/releases/tag/v5.0.2)

### Cómo usar las referencias

Se conservan las ediciones de la memoria, sin afirmar que sean las más recientes. Los catálogos ISO no sustituyen el texto completo licenciado de sus controles. Los IDs y correspondencias concretos se cotejan con la edición fijada antes de utilizarlos como referencias validadas. No se reproduce texto ISO normativo.

Los plazos, causales, reglas de edad, requisitos sectoriales y decisiones jurídicas se aportan desde el perfil revisado. El manual no fija valores legales universales ni convierte parámetros de laboratorio en política productiva.

### Huellas de la línea base local

propuesta_07.tex

```text
be2fdc4bfb4231985c7efe43d2658caff1d355fb14898f1cd43167781bdcd102
```

SPEC_AUTOMATIZACIONES.md

```text
97411e12a976bc451df32e4b317bbee30c35a10c98b2f094dc84979496ad78d2
```

CATALOGO_VALIDACIONES_MCP.json

```text
2d87a4c393b4ae81960d71a47422b7f05a32dca38c188d5689ea677be6b890f9
```

