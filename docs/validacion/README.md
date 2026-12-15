> Documento de mantenimiento. Las cifras históricas se contrastan con la [campaña Linux](CAMPANA_LINUX.md).

# Validación de la herramienta contra el SPEC

Esta carpeta contrasta lo que cada módulo (M01–M12) **hace hoy** con lo que **exige el SPEC**. Casi todo es generado: no editar a mano `CONSOLIDADO.md` ni `M01..M12.md`.

## Qué leer
| Archivo | Para qué |
|---|---|
| `CONSOLIDADO.md` | Resumen por módulo, porcentajes, las reglas de la campaña de referencia con sus controles C01–C27 y puntos de ficha, un ejemplo trabajado por módulo, matriz de controles, brechas y patrones transversales. |
| `M01.md` … `M12.md` | Expediente de un módulo: exigencias del SPEC frente a la herramienta, reglas, evidencia necesaria y efecto de su ausencia, brechas y cada escenario con su entrada y su resultado real. |

## Cómo funciona
- Un **escenario** (`tests/validation/scenarios_mXX.py`) es una entrada sintética (código, evidencia, referencia del operador) más el resultado esperado según el SPEC y lo observado hoy.
- El test (`tests/validation/test_validacion.py`) ejecuta cada escenario con el verificador real y falla si el comportamiento cambia. También comprueba invariantes: `legal_conclusion = not_determined`, `planned = executed + not_executed`, sin `pass` sin casos aprobados.
- `scripts/gen_validacion.py` ejecuta los mismos escenarios y escribe esta carpeta.
- Una **brecha** es un escenario con `conforms=False`, una `severity` (crítica, mayor, menor) y un `theme` (patrón transversal). **No se corrige al documentarla.**

## Comandos
```bash
bash scripts/dev.sh test tests/validation     # valida (los escenarios de M11 con servidor TLS local requieren openssl)
bash scripts/dev.sh validation         # regenera todo
bash scripts/dev.sh validation M05     # un solo expediente
```

## Métricas
- **E%**: cada exigencia del SPEC suma 1 si todos sus escenarios conforman, 0,5 si algunos, 0 si ninguno.
- **R%**: reglas que el verificador evalúa sin depender de lo que aporta el operador (clases *observa* y *ejecuta*). Una R% baja indica que el veredicto descansa en un reporte aportado, no que la regla sea mala.
- **Índice**: conformes / (conformes + pesos de brechas); crítica 5, mayor 3, menor 1. Interno, no normativo.
- **Pass indebido**: brechas en las que el módulo resulta `pass` aunque el SPEC pide detectar o declarar un límite.
- Nada de esto es cobertura legal.

## Añadir o cerrar
1. Regla nueva o cambiada → añadir/actualizar su escenario (bueno, malo y ausente) en `scenarios_mXX.py` y regenerar.
2. Brecha corregida (con confirmación del usuario) → su escenario falla; pasarlo a `conforms=True` con el comportamiento nuevo y regenerar.
3. Cada `Scenario` declara: entrada, `req` (exigencia del SPEC que contrasta), `spec_expected`, `expect_result`/`expect_cases`/`expect_no`/`expect_limits`, y opcionalmente `showcase`, `expect_controls`/`expect_points` (propagación), `live` (objetivo vivo sintético) y `forbid_in_report` (valores que no pueden aparecer).
