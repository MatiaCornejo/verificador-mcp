# Contraste de los criterios del org-baseline con la Ley 21.719

Fuente: texto consolidado de la Ley 19.628 (modificada por la Ley 21.719), BCN LeyChile, idNorma=141599, versión 2026-12-01. https://www.bcn.cl/leychile/navegar?idNorma=141599
Descargado el 2026-10-23. **Es insumo para revisión de legal, no una conclusión jurídica.** Las citas son de la versión que rige desde el 2026-12-01.

| Criterio en el repo | Valor actual | Qué dice el texto | Estado |
|---|---|---|---|
| `M05.age_rule.min_age` / perfil `minor` | 14 | Art. 16 quáter: niños = menores de 14, adolescentes = 14 a <18. Niños: consentimiento de padres/representantes. Datos **sensibles** de adolescentes **menores de 16**: solo con consentimiento de padres/representantes. | Coincide para 14. Falta modelar el umbral de 16 para datos sensibles (salud lo es). Legal debe decidir si se agrega como regla. |
| `M07.deadline_rule` | 30 días corridos | Art. 11: responder a más tardar en 30 días corridos desde el ingreso; prórroga por una sola vez, hasta 30 días corridos más. Reclamo ante la Agencia: 30 días **hábiles**. | Coincide. La prórroga y el reclamo (30 hábiles) no están en la regla. |
| `M08.geolocation` | 100 m / 60 s | Art. 16 sexies: no fija precisión ni intervalo; exige informar tipo, finalidad y duración. | **Sin respaldo legal.** Es un valor de la organización, no de la ley. |
| `M09.retention` | 90 días | Hay obligación de no conservar más de lo necesario (art. 14 ter lo cita al informar), pero la ley no fija un plazo. | **Sin respaldo legal.** Lo define la organización. |
| Brechas de seguridad (`M12`, incidentes) | — | Art. 14 sexies: reportar a la Agencia "sin dilaciones indebidas"; si afecta datos sensibles o de menores de 14, avisar también a los titulares. | La ley no fija horas. |
| Encargados de tratamiento | — | Art. 15 bis: contrato con objeto, duración, finalidad, tipo de datos, categorías de titulares y derechos/obligaciones. | Cada proyecto debe aportar la evidencia del contrato con sus encargados (regla `M10.PROVIDER_CONTRACT_METADATA_INCOMPLETE`). |

Los contrastes específicos de un proyecto (clasificación, bases de licitud, consentimientos, hallazgos sobre la app) se llevan en las notas de ese proyecto, fuera del repositorio.
