# Contribuir

Verificador de privacidad 1.0 es código abierto bajo la [licencia Apache 2.0](LICENSE).

## Antes de empezar

- Si vas a usar el verificador, lee la [guía de configuración](docs/GUIA_CONFIGURACION.md).
- Si vas a cambiarlo, lee la [arquitectura](docs/arquitectura/README.md) y la [guía de mantenimiento](docs/mantenimiento/guia.md).
- Usa solo datos sintéticos en pruebas y ejemplos. Nunca incluyas datos personales reales, credenciales ni exportaciones de sistemas reales.

## Flujo

1. Trabaja en una rama.
2. Ejecuta las comprobaciones en Docker: `bash scripts/dev.sh contracts`, `bash scripts/dev.sh test` y `bash scripts/dev.sh docs-check`.
3. Para una regla nueva, incluye un caso favorable, uno adverso y uno sin evidencia. Verifica también un control que deba quedar sin cambios.
4. No edites a mano los documentos generados: `docs/tools/*.md` sale de `scripts/gen_tool_docs.py` y `docs/validacion/M*.md` de `scripts/gen_validacion.py`.
5. Si cambias los marcadores `<!-- usuario:inicio -->` y `<!-- usuario:fin -->`, revisa también `packaging/build_release.py`.

## Decisiones que no se resuelven en un cambio de código

Los cambios que afectan a criterios de cumplimiento, a los textos normativos o a los criterios de referencia requieren la revisión de la persona responsable, no solo la de quien revisa el código.

## Licencia de las contribuciones

Al enviar un aporte aceptas que se distribuya bajo Apache 2.0, según la sección 5 de la [licencia](LICENSE).
