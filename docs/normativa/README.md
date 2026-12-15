# Normativa de referencia

Texto oficial de la Ley 19.628 tal como la deja la **Ley 21.719** (protección y tratamiento de datos personales), guardado para consulta y para anclar pruebas. **No sustituye al `SPEC_AUTOMATIZACIONES.md`**: ante duda manda el SPEC. El verificador no emite conclusiones jurídicas; estos textos solo permiten citar artículos.

## Fuente
- BCN LeyChile, Ley 19.628 versión **2026-12-01** (idNorma 141599): https://www.bcn.cl/leychile/navegar?idNorma=141599
- BCN LeyChile, Ley 21.719 (idNorma 1209272), texto modificatorio: https://www.bcn.cl/leychile/navegar?idNorma=1209272
- Descargado el 2026-10-23 desde `https://nuevo.leychile.cl/servicios/Consulta/obtxml?opt=7&idNorma=<id>`.
- La versión 2026-12-01 **aún no rige** (el artículo primero de la Ley 21.719 entra en vigencia el 1 de diciembre de 2026). Revisar si hay modificaciones posteriores antes de citar.

## Archivos
| Archivo | Contenido | SHA-256 |
|---|---|---|
| `ley-19628-version-2026-12-01.xml` | XML oficial de la BCN | `3e3d2f5fd5bb2f75f5b70d1916cd34357ce28e9469434c1162a3c01d0dbda000` |
| `ley-19628-version-2026-12-01.txt` | Texto plano derivado del XML (sin etiquetas, espacios colapsados) | `df08b3eb994a64424b581a9e296705d2beef40872041da820232b7d97bce2e4e` |
| `ley-21719-texto-modificatorio.xml` | Articulado de la Ley 21.719 (solo modificaciones) | `4b60e4c81b043b7f74f744c711ea9a382be2f38db6732ab6b8a0728a5c64480c` |
| `ARTICULOS_RELEVANTES.md` | Extracto literal de arts. 2, 11, 12, 14 ter, 14 quinquies, 14 sexies, 15 bis, 15 ter, 16, 16 bis, 16 quáter, 16 sexies | (derivado del `.txt`) |

## Texto de la ley del proyecto
El proyecto aporta además el texto completo de la Ley 21.719 en `compliance-security/Ley/Ley 21719.md` (sha256 en `catalogs/normativa.json`). Las citas de las reglas de extensión (arts. 8° bis, 14 quinquies, 15 bis, 16 ter) coinciden con él y con el XML de la BCN; un test lo comprueba.

## Cómo se usa
- `tests/unit/test_normativa.py` comprueba que los archivos no cambian (hash) y que los criterios del `org-baseline` cubren las categorías de datos sensibles del art. 2 letra g).
- Los valores que la ley no fija (retención, precisión de geolocalización, plazos internos) los define la organización; ver `CONTRASTE_ORG_BASELINE.md` (esta carpeta) para el contraste.
