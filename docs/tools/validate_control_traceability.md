# validate_control_traceability

Estado: **implementado**.

## Llamada
Llamada común + `card_ids?`, `mapping_ids?` (TR01..TR09), `platforms?`. Lo no pedido se declara fuera de alcance.

## Entradas
Referencia `trace`: `pinned_editions`, `known_identifiers` (por `estándar:edición`), `links[{mapping_id,standard,edition,identifier,platform,rule_ids,justification,tested,evidence}]`.

## Errores
`UNKNOWN_REFERENCE`, `EDITION_MISMATCH`, `GROUP_WITHOUT_ATOMIC_SELECTION`, `WRONG_PLATFORM`, `RULE_NOT_IMPLEMENTED`, `CRITERION_MISSING`, `EVIDENCE_SCOPE_MISMATCH`, `MAPPING_JUSTIFICATION_PENDING`.

## Límites
Un enlace válido es propiedad documental, no prueba de eficacia. Los identificadores se validan contra el catálogo local `catalogs/standards/` (ASVS 5.0.0, MASVS 2.1.0, TCASVS 5.0.2, MASWE 1.0, Top 10 2025 e ISO 27001/27002/27034 como documentos del proyecto) o contra los `known_identifiers` del operador; una norma sin fuente => `pending_source` (no usa Internet ni otra edición). Un numeral ISO que el documento del proyecto no desarrolla => `unknown_reference`. ISO 27001 y 27002 permanecen distintos.

## Salida adicional
`official_references` (los IDs exactos del catálogo con su estado `official_identifier_checked`) y `reference_text_check` (las referencias en texto de las familias TR comprobadas contra las fuentes locales; `unresolved` indica lo que la fuente local no desarrolla, no un error de la familia).
