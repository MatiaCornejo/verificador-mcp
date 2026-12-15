# validate_surface_coverage

Estado: **implementado** · evalúa cada superficie WEB01..DSK10 del catálogo.

## Llamada
Llamada común + `platforms?` (web, api, mobile, desktop; deben estar en el perfil).

## Regla de conteo
Un caso aportado cuenta para una superficie sólo si declara su plataforma: `"surface": "web|api|mobile|desktop|worker"` en el caso. Un caso de API no acredita MOB*/DSK*; un caso sin `surface` no cuenta para ninguna.

## Resultado
Por superficie: `technical_result`, origen, casos ejecutados. `coverage_by_platform` cuenta superficies con/sin casos. Superficie sin casos => `inconclusive`, nunca `pass`. `standard_reference_check` comprueba que cada capítulo o requisito de ASVS/MASVS/TCASVS citado por las superficies exista en el catálogo local (`checked`, `unresolved`); un capítulo citado no es un requisito probado.

## Límites
Móvil/escritorio no tienen conector de dispositivo/OS: sólo manifiestos y evidencia aportada.
