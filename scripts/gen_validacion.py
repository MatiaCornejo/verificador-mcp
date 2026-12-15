"""Regenera docs/validacion/*.md ejecutando los escenarios de tests/validation (no se editan a mano).

Uso: bash scripts/dev.sh validation [M04 ...]   (sin argumentos: todos los módulos y el consolidado)
"""
from __future__ import annotations

import importlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT / "tests", ROOT / "tests" / "validation"):
    sys.path.insert(0, str(p))

from framework import SEVERITIES, SEVERITY_WEIGHT, execute, metrics, mismatches, req_status, validate_registry  # noqa: E402
from verificador_mcp.control_map import CONTROL_RULES  # noqa: E402
from verificador_mcp.point_map import TABLE as POINT_TABLE  # noqa: E402
from verificador_mcp.registry import get_check  # noqa: E402

OUT = ROOT / "docs" / "validacion"
COMMON = ("artifact_digest", "cobertura total")  # limitaciones presentes en casi todas las corridas
NOISE = ("sin material aplicable en las entradas", "standard_refs:")  # se resumen en una línea
CLASSES = ("observa", "ejecuta", "aportada, sonda disponible", "aportada, sonda ausente", "aportada", "sin escenario")
CLASS_MEANING = {
    "observa": "el verificador observa por sí mismo el repositorio (código, esquemas, manifiestos, OpenAPI)",
    "ejecuta": "el verificador ejecuta la prueba con una sonda real (`executed_by_verifier`)",
    "aportada, sonda disponible": "en los escenarios solo analiza un reporte que aporta el operador, pero existe una sonda registrada que puede ejecutar la prueba (necesita un objetivo de ensayo y casos del operador)",
    "aportada, sonda ausente": "solo analiza un reporte que aporta el operador y la sonda que debería ejecutar la prueba no está registrada",
    "aportada": "solo analiza archivos o reportes que aporta el operador (`provided_report`), sin que el SPEC pida una sonda propia",
    "sin escenario": "ningún escenario la ejercita todavía",
}
REPORT_KEYS = ("technical_result", "human_review_status", "legal_conclusion", "execution_status", "coverage")


def fence(text: str, lang: str = "") -> str:
    return f"```{lang}\n{text.rstrip()}\n```"


def md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def load(check_id: str):
    mod = importlib.import_module(f"scenarios_{check_id.lower()}")
    errs = validate_registry(mod.SCENARIOS, mod.REQUIREMENTS)
    if errs:
        raise SystemExit(f"{check_id}: registro inconsistente: " + "; ".join(errs))
    chk = get_check(check_id)
    outcomes = {s.sid: execute(s, check_id) for s in mod.SCENARIOS}
    stale = {s.sid: m for s in mod.SCENARIOS if (m := mismatches(s, outcomes[s.sid]))}
    if stale:
        raise SystemExit(f"{check_id}: escenarios desactualizados: {stale}")
    return {"id": check_id, "mod": mod, "chk": chk, "out": outcomes,
            "m": metrics(chk.rules, mod.SCENARIOS, mod.REQUIREMENTS, outcomes)}


def reverse_maps():
    ctl: dict[str, list[str]] = {}
    for cid, rules in CONTROL_RULES.items():
        for r in rules:
            ctl.setdefault(r, []).append(cid)
    pts: dict[str, list[str]] = {}
    for pid, (_fam, rules) in POINT_TABLE.items():
        for r in rules:
            pts.setdefault(r, []).append(pid)
    return ctl, pts


_SEEN: dict[str, str] = {}  # texto de entrada largo -> primer escenario que lo muestra (se reinicia por expediente)


def _block(sid: str, label: str, txt: str, lang: str) -> str:
    if len(txt) > 160 and txt in _SEEN and _SEEN[txt] != sid:
        return f"{label}: igual que en {_SEEN[txt]}."
    _SEEN.setdefault(txt, sid)
    return f"{label}:\n\n" + fence(txt, lang)


def render_input(s) -> str:
    parts = []
    cut = lambda t: t if len(t) <= 1500 else t[:1500] + f"\n… ({len(t)} caracteres en total; truncado)"  # noqa: E731
    for rel, content in s.code.items():
        as_json = isinstance(content, (dict, list))
        txt = json.dumps(content, ensure_ascii=False, separators=(", ", ": ")) if as_json else str(content)
        if as_json and len(txt) > 1200:
            txt = txt[:1200].rsplit("\n", 1)[0] + "\n… (truncado)"
        parts.append(_block(s.sid, f"Archivo `{rel}`", cut(txt), "json" if as_json else ""))
    for rel, content in s.evidence.items():
        if s.bind_lists and isinstance(content, list) and rel in ("credentials.json", "decisions.json", "provenance.json"):
            content = {"scope_id":"scope1", "artifact_revision":"release-12", "items":content}
        txt = json.dumps(content, ensure_ascii=False, separators=(", ", ": ")) if isinstance(content, (dict, list)) else str(content)
        parts.append(_block(s.sid, f"Evidencia `{rel}`", cut(txt), "json" if rel.endswith(".json") else ""))
    parts.append(_block(s.sid, "Referencia del operador (contenido de la clave del check)", json.dumps(s.reference, ensure_ascii=False, separators=(", ", ": ")), "json"))
    if s.top_reference:
        parts.append(_block(s.sid, "Referencia de primer nivel", json.dumps(s.top_reference, ensure_ascii=False, separators=(", ", ": "))[:1500], "json"))
    if s.live_note:
        parts.append(f"Objetivo vivo sintético: {s.live_note}")
    if s.active_tests:
        parts.append("Modo: `isolated_test` (perfil de ensayo autorizado).")
    return "\n\n".join(parts)


def render_cases(o) -> str:
    groups: dict[tuple, list] = {}
    for rule, status, origin, observed, _ev, code in o.cases:
        groups.setdefault((rule, status, origin), []).append((observed, code))
    rows = ["| Regla | Estado | Origen | Nº | Observación (primer caso) |", "|---|---|---|---|---|"]
    passed = []
    for (rule, status, origin), items in sorted(groups.items()):
        if status == "passed":
            passed.append(f"`{rule.split('.', 1)[1]}`" + (f"×{len(items)}" if len(items) > 1 else ""))
            continue
        first = md(items[0][0] or items[0][1] or "—")
        rows.append(f"| `{rule}` | {status} | {origin} | {len(items)} | {first[:110]} |")
    if passed:
        rows.append(f"| passed | passed | — | {sum(1 for c in o.cases if c[1] == 'passed')} | {', '.join(passed)} |")
    return "\n".join(rows)


def result_excerpt(o) -> str:
    data = json.loads(o.result_json)
    ex = {k: data[k] for k in REPORT_KEYS if k in data}
    ex["findings"] = [
        {k: f.get(k) for k in ("rule_id", "status", "observed", "control_refs", "standard_refs", "reason_code") if f.get(k) not in (None, [], "")}
        for f in data.get("findings", [])[:3]
    ]
    ex["findings_total"] = len(data.get("findings", []))
    ex["limitations"] = [x[:140] for x in data.get("limitations", []) if not any(c in x for c in COMMON + NOISE)][:3]
    return json.dumps(ex, ensure_ascii=False, indent=1)


def propagation(s, o) -> str:
    bits = [f"control {c} → {r}" for c, r in o.controls.items()] + [f"punto {p} → {r}" for p, r in o.points.items()]
    return "; ".join(bits)


def scenario_block(a, s, with_result: bool = False) -> list[str]:
    o = a["out"][s.sid]
    L = [f"### {s.sid} · {s.title}", ""]
    L.append(f"- **Tipo:** {s.kind} · **Exigencia:** {s.req} · **Conformidad:** {'conforme' if s.conforms else f'BRECHA {s.severity}'}")
    L.append(f"- **Esperado según el SPEC:** {s.spec_expected}")
    L.append(f"- **Observado:** `technical_result = {o.result}` · `human_review_status = {o.human}` · "
             f"casos planned={o.coverage['planned']} executed={o.coverage['executed']} not_executed={o.coverage['not_executed']}")
    if o.controls or o.points:
        L.append(f"- **Propagación:** {propagation(s, o)}")
    if not s.conforms:
        L.append(f"- **Brecha:** {s.gap}")
    L += ["", "Entrada:", "", render_input(s), "", "Casos observados:", "", render_cases(o)]
    lims = [x for x in o.limitations if not any(c in x for c in COMMON + NOISE)]
    cond = sum(1 for x in o.limitations if "sin material aplicable en las entradas" in x)
    if lims or cond:
        L += ["", "Limitaciones declaradas:", ""] + [f"- {x[:220]}" for x in lims]
        if cond:
            L.append(f"- {cond} regla(s) condicional(es) sin material en las entradas: no evaluadas.")
    if with_result:
        L += ["", "Extracto del `result.json` real:", "", fence(result_excerpt(o), "json")]
    return L


def build_dossier(a) -> str:
    _SEEN.clear()
    mod, chk, m, out = a["mod"], a["chk"], a["m"], a["out"]
    cid = a["id"]
    ctl, pts = reverse_maps()
    by_req: dict[str, list] = {}
    for s in mod.SCENARIOS:
        by_req.setdefault(s.req, []).append(s)
    gaps = [s for s in mod.SCENARIOS if not s.conforms]
    kinds = Counter(s.kind for s in mod.SCENARIOS)
    L: list[str] = []
    a_ = L.append
    a_(f"# Expediente de validación {cid}")
    a_("")
    a_(f"> Generado por `scripts/gen_validacion.py` desde `tests/validation/scenarios_{cid.lower()}.py`; no editar a mano. "
       "Cada escenario se ejecuta con el verificador real sobre entradas sintéticas.")
    a_("")
    a_(f"- **Módulo:** {mod.TITLE} (SPEC {mod.SPEC_SECTION}) · herramienta `{mod.TOOL}` · método `{chk.method}`")
    a_(f"- **Escenarios:** {m['n']} ({', '.join(f'{v} {k}' for k, v in sorted(kinds.items()))}) · conformes con el SPEC: {m['conformes']} · brechas: "
       + ", ".join(f"{m['sev'][x]} {x}" for x in SEVERITIES))
    a_(f"- **Exigencias del SPEC cubiertas (E%):** {m['e_pct']:.0f}% · **Reglas que el verificador observa o ejecuta por sí mismo (R%):** {m['r_pct']:.0f}% "
       f"({m['counts']['observa'] + m['counts']['ejecuta']}/{len(chk.rules)}) · **Índice ponderado:** {m['index']:.0f}%")
    if m["false_pass"]:
        a_(f"- **Pass indebido:** {m['false_pass']} escenario(s) con brecha en los que el módulo resulta `pass` aunque el SPEC pide detección o límite.")
    if m["unreliable_pass"]:
        a_("- **⚠ No confiable para `pass`:** hay al menos una brecha crítica; un `pass` de este check puede ser falso.")
    a_("- Siempre se cumple: `legal_conclusion = not_determined`, `planned = executed + not_executed`, sin `pass` sin casos aprobados.")
    a_("- Limitaciones omitidas abajo por aparecer en casi toda corrida: `artifact_revision` sin contrastar con contenido (falta `artifact_digest`) y 'no es cobertura total'.")
    a_("")

    a_("## 1. Exigencias del SPEC frente a la herramienta")
    a_("")
    a_("| Id | SPEC | Exigencia | Estado | Escenarios | Brechas |")
    a_("|---|---|---|---|---|---|")
    for r in mod.REQUIREMENTS:
        ss = by_req[r.rid]
        bad = ", ".join(s.sid for s in ss if not s.conforms) or "—"
        a_(f"| {r.rid} | {r.spec_ref} | {md(r.text)} | **{req_status(ss)}** | {', '.join(s.sid for s in ss)} | {bad} |")
    a_("")
    a_("*Cubierta en lo examinado* = todos sus escenarios conforman (1 punto); *parcial* = hay escenarios que no (0,5); *no cubierta* = ninguno conforma (0). "
       "Cubierta no significa completa: el análisis es por patrones.")
    a_("")

    a_("## 2. Reglas, controles y puntos de ficha")
    a_("")
    a_("| Regla | Clase | Cond. | Ext. | Controles | Puntos | Escenarios |")
    a_("|---|---|---|---|---|---|---|")
    for rs in chk.rules:
        sc = sorted({s.sid for s in mod.SCENARIOS if any(c[0] == rs.rule_id for c in out[s.sid].cases)})
        a_(f"| `{rs.rule_id}` | {m['classes'][rs.rule_id]} | {'sí' if rs.optional else 'no'} | {'sí' if rs.extension else '—'} | "
           f"{', '.join(sorted(ctl.get(rs.rule_id, []))) or '—'} | {', '.join(sorted(pts.get(rs.rule_id, []))) or '—'} | {', '.join(sc[:6]) + ('…' if len(sc) > 6 else '') or '—'} |")
    a_("")
    a_("Clases: " + "; ".join(f"**{k}**: {v}" for k, v in CLASS_MEANING.items()) + ".")
    a_("")
    a_("| Clase | Reglas |")
    a_("|---|---|")
    for k in CLASSES:
        a_(f"| {k} | {m['counts'][k]} |")
    a_("")

    a_("## 3. Evidencia necesaria y efecto de su ausencia")
    a_("")
    a_("| Entrada | Quién la aporta | Exigencias | Si falta | Escenario |")
    a_("|---|---|---|---|---|")
    for row in mod.EVIDENCE:
        a_("| " + " | ".join(md(x) for x in row) + " |")
    a_("")

    a_("## 4. Brechas frente al SPEC")
    a_("")
    if not gaps:
        a_("Ninguna.")
    for sv in SEVERITIES:
        for s in (g for g in gaps if g.severity == sv):
            a_(f"- **[{sv}] {s.sid}** ({s.req}): {s.title}. {s.gap}")
    notes = getattr(mod, "NOTES", [])
    if notes:
        a_("")
        a_("Observaciones de documentación o mapeo (no puntúan):")
        a_("")
        for n in notes:
            a_(f"- {n}")
    a_("")
    a_("Estas brechas no se corrigen aquí: se confirman con el responsable antes de tocar reglas. Cuando una se cierre, su escenario falla y debe actualizarse.")
    a_("")

    a_("## 5. Escenarios")
    for s in mod.SCENARIOS:
        a_("")
        L.extend(scenario_block(a, s, with_result=s.showcase))
    a_("")
    a_("## 6. Reproducir")
    a_("")
    a_(fence(f"bash scripts/dev.sh test tests/validation -k {cid}\nbash scripts/dev.sh validation {cid}", "bash"))
    return "\n".join(L) + "\n"


THEME_TEXT = {
    "vacuo": ("Lo omitido o no reconocido se aprueba por omisión (pass vacuo)",
              "Un campo que el reporte aportado no trae se interpreta como lista vacía, `False` o `None == None`, o un valor fuera del vocabulario cae en el `else`, y el caso queda `passed` en lugar de `inconclusive`."),
    "sonda": ("El ensayo activo no existe (sonda no registrada)",
              "En las operaciones señaladas falta una sonda de ejecución. El escenario queda sin acreditar."),
    "patrones": ("Detección por patrones: lenguajes, líneas, formatos y listas fijas",
                 "El análisis es por patrones: lo que no coincide queda `passed` o sin caso, a veces sin un límite que lo diga."),
    "capacidad": ("Exigencias del SPEC sin regla, lector o campo",
                  "El SPEC pide comprobar algo (identidad, rol insuficiente, cadena hasta el control, categorías especiales, RPO, eventos de worker…) para lo que no hay regla, lector o campo de evidencia."),
    "declarado": ("Lo aportado se acepta tal como lo declara el operador",
                  "El verificador no acredita autenticidad, vigencia ni revisión de lo aportado, o lo vincula a la revisión de forma débil; lo declara como `provided_report`."),
    "consistencia": ("Errores internos, vocabularios inconsistentes y ruido",
                     "Excepciones internas que abortan el check, vocabularios que no coinciden entre lector y regla, limitaciones engañosas y reglas que bloquean el `pass` sin necesidad."),
}


def _theme_rows(allg) -> list[str]:
    rows = []
    for key, (title, why) in THEME_TEXT.items():
        hits = [s for _c, s in allg if s.theme == key]
        if hits:
            rows.append(f"- **{title}** (brechas registradas {len(hits)}): {why} Escenarios: {', '.join(s.sid for s in hits)}.")
    return rows


def build_consolidado(analyses: list) -> str:
    ctl, pts = reverse_maps()
    cls_of = {r: c for a in analyses for r, c in a["m"]["classes"].items()}
    unreliable = {a["id"] for a in analyses if a["m"]["unreliable_pass"]}
    own = ("observa", "ejecuta")
    L: list[str] = []
    a_ = L.append
    n_scn = sum(a["m"]["n"] for a in analyses)
    n_rules = sum(len(a["chk"].rules) for a in analyses)
    a_("# Consolidado de validación de los módulos M01–M12")
    a_("")
    a_("> Generado por `scripts/gen_validacion.py`; no editar a mano. Cada cifra sale de escenarios ejecutados con el verificador real sobre entradas sintéticas "
       "(`tests/validation/`). No es cobertura legal: `legal_conclusion` es siempre `not_determined`.")
    a_("")
    a_(f"**{len(analyses)} módulos · {n_rules} reglas · {n_scn} escenarios.** Cada escenario fija lo que la herramienta hace hoy y lo contrasta con lo que exige el SPEC; las diferencias quedan como brechas "
       "pendientes en esta edición.")
    a_("")
    a_("## 1. Resumen por módulo")
    a_("")
    a_("| Módulo | Reglas | E% SPEC | R% propia | Índice | Escenarios | Brechas (crít/mayor/menor) | Pass indebido | `pass` del módulo |")
    a_("|---|---|---|---|---|---|---|---|---|")
    tot = Counter()
    for a in analyses:
        m, chk = a["m"], a["chk"]
        s = m["sev"]
        own_n = m["counts"]["observa"] + m["counts"]["ejecuta"]
        verdict = "**no confiable**" if m["unreliable_pass"] else "con reservas"
        a_(f"| [{a['id']}]({a['id']}.md) {a['mod'].TITLE.split(': ', 1)[-1]} | {len(chk.rules)} | {m['e_pct']:.0f}% | {m['r_pct']:.0f}% ({own_n}/{len(chk.rules)}) | "
           f"{m['index']:.0f}% | {m['n']} | {s['crítica']}/{s['mayor']}/{s['menor']} | {m['false_pass']} | {verdict} |")
        tot.update({"rules": len(chk.rules), "own": own_n, "n": m["n"], "fp": m["false_pass"], **{k: v for k, v in s.items()}})
    a_(f"| **Total** | {tot['rules']} | — | {100 * tot['own'] / tot['rules']:.0f}% ({tot['own']}/{tot['rules']}) | — | {tot['n']} | "
       f"{tot['crítica']}/{tot['mayor']}/{tot['menor']} | {tot['fp']} | — |")
    a_("")
    a_("## 2. Cómo se leen las cifras y cómo se valida")
    a_("")
    a_("- **E% SPEC:** cada exigencia del módulo (derivada de su sección del SPEC) suma 1 si todos sus escenarios conforman, 0,5 si algunos, 0 si ninguno. Mide qué parte de lo que el SPEC pide hace la herramienta en lo examinado.")
    a_("- **R% propia:** porcentaje de reglas que el verificador evalúa **sin depender de lo que aporta el operador** (clases *observa* y *ejecuta*). Una regla de baja R% no es mala: significa que su veredicto descansa en un reporte aportado y, por la regla del proyecto, un reporte aportado no es prueba ejecutada.")
    a_(f"- **Índice:** conformes / (conformes + pesos de brechas), con peso crítica={SEVERITY_WEIGHT['crítica']}, mayor={SEVERITY_WEIGHT['mayor']}, menor={SEVERITY_WEIGHT['menor']}. Métrica interna para comparar módulos; no es normativa.")
    a_("- **Pass indebido:** escenarios con brecha en los que el módulo resulta `pass` aunque el SPEC pide detectar algo o declarar un límite. **`pass` del módulo:** *no confiable* si hay una brecha crítica; *con reservas* en el resto (un `pass` siempre significa 'sin hallazgos en lo examinado').")
    a_("- **Severidad de las brechas:** *crítica* = el módulo aprueba un defecto que el SPEC exige detectar sin que el reporte lo advierta; *mayor* = falta una capacidad o un pass vacuo que el operador no puede notar; *menor* = ruido, falso positivo o inconsistencia que no lleva a aprobar.")
    a_("")
    a_("**Clases de regla** (según el origen de los casos que producen sus escenarios):")
    a_("")
    for k in CLASSES:
        a_(f"- *{k}*: {CLASS_MEANING[k]}.")
    a_("")
    a_("**Origen de la evidencia:** `static_inspection` (el verificador lo observó), `provided_report` (aportado por el operador; no es prueba ejecutada), `executed_by_verifier` (sondas `tls-handshake`, `sbom-syft`, `sca-grype`).")
    a_("")
    a_("**Cómo validar la herramienta:**")
    a_("")
    a_(fence("bash scripts/dev.sh test tests/validation        # cada escenario fija lo observado; falla si el comportamiento cambia\n"
             "bash scripts/dev.sh validation            # regenera docs/validacion/*.md y este consolidado\n"
             "bash scripts/dev.sh validation M05        # un solo módulo", "bash"))
    a_("")
    a_("Para añadir un escenario: una entrada `Scenario(...)` en `tests/validation/scenarios_mXX.py` con la entrada sintética, el resultado esperado según el SPEC y lo observado hoy; si la herramienta no cumple, `conforms=False` con `gap` y `severity`. "
       "Cuando una brecha se cierre, su escenario falla y debe actualizarse (pasa a conforme y el expediente se regenera).")
    a_("")
    a_("### Formato de salida")
    a_("")
    a_("Cada ejecución escribe en `reports_root/<report_id>/`: `context.json`, `cases.json` (un caso por observación: `rule_id`, `status`, `expected`, `observed`, `origin`, `evidence_ids`, `reason_code`), "
       "`result.json` (resultado agregado: `technical_result`, `human_review_status`, `legal_conclusion`, `coverage`, `findings` con `control_refs` y `standard_refs`, `limitations`), "
       "`evidence-manifest.json` y `report.md`. Estados: `pass`, `fail`, `review_required`, `inconclusive`, `unsupported`; `not_executed` es solo de caso. Reglas: sin evidencia → nunca `pass`; "
       "cero casos → nunca `pass`; los reportes no llevan valores sensibles; `planned = executed + not_executed`.")
    a_("")
    a_("## 3. Reglas, clases y controles")
    a_("")
    a_(f"Las {sum(len(x['chk'].rules) for x in analyses)} reglas con su clase, los controles C01–C27 que las consumen (`control_map`, `agent_proposed`) y los puntos de ficha que las usan (`point_map`).")
    a_("")
    a_("| Módulo | Regla | Clase | Cond. | Ext. | Controles | Puntos | Escenarios que la ejercitan |")
    a_("|---|---|---|---|---|---|---|---|")
    for a in analyses:
        for rs in a["chk"].rules:
            n = sum(1 for s in a["mod"].SCENARIOS if any(c[0] == rs.rule_id and c[1] != "not_executed" for c in a["out"][s.sid].cases))
            a_(f"| {a['id']} | `{rs.rule_id.split('.', 1)[1]}` | {a['m']['classes'][rs.rule_id]} | {'sí' if rs.optional else 'no'} | {'sí' if rs.extension else '—'} | "
               f"{', '.join(sorted(ctl.get(rs.rule_id, []))) or '—'} | {', '.join(sorted(pts.get(rs.rule_id, []))) or '—'} | {n} |")
    a_("")
    a_("## 4. Ejemplo trabajado por módulo")
    a_("")
    a_("Para cada módulo, un escenario con su entrada, los casos que produce, el extracto del `result.json` real y cómo se propaga al control y a la ficha.")
    a_("")
    for a in analyses:
        sc = next((s for s in a["mod"].SCENARIOS if s.showcase), None)
        if sc is None:
            continue
        a_(f"### {a['id']} · {a['mod'].TITLE.split(': ', 1)[-1]} — {sc.title}")
        a_("")
        L.extend(scenario_block(a, sc, with_result=True)[2:])  # sin el título del escenario
        a_("")
    a_("## 5. Matriz de controles C01–C27")
    a_("")
    a_("Reglas mapeadas por control y cuántas el verificador evalúa por sí mismo. Un control no queda cerrado por un `pass` de sus reglas: `validate_control` devuelve `inconclusive` si alguna regla mapeada carece de evidencia.")
    a_("")
    a_("| Control | Reglas | propias | aportadas | aportadas, con sonda | % propias | Módulos | Módulo con brecha crítica |")
    a_("|---|---|---|---|---|---|---|---|")
    for cid in sorted(CONTROL_RULES):
        rules = list(dict.fromkeys(CONTROL_RULES[cid]))
        cnt = Counter(cls_of.get(r, "sin escenario") for r in rules)
        mods = sorted({r.split(".")[0] for r in rules})
        dep = [x for x in mods if x in unreliable]
        propias = cnt["observa"] + cnt["ejecuta"]
        a_(f"| {cid} | {len(rules)} | {propias} | {cnt['aportada']} | {cnt['aportada, sonda disponible'] + cnt['aportada, sonda ausente']} | {100 * propias / len(rules):.0f}% | {', '.join(mods)} | {', '.join(dep) or '—'} |")
    a_("")
    a_("## 6. Fichas y puntos")
    a_("")
    a_("Puntos de ficha cuyo mapeo (`point_map`) incluye al menos una regla que el verificador evalúa por sí mismo.")
    a_("")
    a_("| Ficha | Puntos mapeados | Con alguna regla propia | Solo con reglas aportadas |")
    a_("|---|---|---|---|")
    cards: dict[str, list[tuple[str, list[str]]]] = {}
    for pid, (_fam, rules) in POINT_TABLE.items():
        cards.setdefault(pid.split(".")[0], []).append((pid, rules))
    for card in sorted(cards):
        pl = cards[card]
        det = sum(1 for _p, rs in pl if any(cls_of.get(r) in own for r in rs))
        a_(f"| {card} | {len(pl)} | {det} | {len(pl) - det} |")
    a_("")
    a_("## 7. Brechas consolidadas")
    a_("")
    allg = [(a["id"], s) for a in analyses for s in a["mod"].SCENARIOS if not s.conforms]
    a_("### Patrones transversales")
    a_("")
    L.extend(_theme_rows(allg))
    a_("")
    a_("### Todas las brechas, por severidad")
    a_("")
    a_("| Severidad | Módulo | Escenario | Exigencia | Descripción |")
    a_("|---|---|---|---|---|")
    for sv in SEVERITIES:
        for cid, s in (x for x in allg if x[1].severity == sv):
            a_(f"| {sv} | {cid} | {s.sid} | {s.req} | {md(s.title)}: {md(s.gap)[:300]} |")
    a_("")
    a_("## 8. Qué no pueden afirmar los módulos hoy")
    a_("")
    from verificador_mcp.probes import IMPLEMENTED_PROBES

    declared = {r.probe_id for a in analyses for r in a["chk"].rules if r.probe_id}
    unregistered = sorted(declared - set(IMPLEMENTED_PROBES))
    if unregistered:
        a_(f"- Sondas activas no registradas que las reglas declaran: {', '.join(f'`{p}`' for p in unregistered)}. Sus reglas solo se evalúan con evidencia aportada (`provided_report`), nunca como prueba ejecutada.")
    else:
        a_("- Todas las sondas que declaran las reglas están registradas. Aun así, una sonda por caso solo ejecuta algo si el operador autoriza un objetivo de ensayo (`test_targets`) y declara los casos (`probe_cases`); sin ellos el ensayo queda `not_executed` y la evidencia sigue siendo `provided_report`.")
    a_("- Móvil y escritorio: solo manifiestos y evidencia aportada, sin conector de dispositivo.")
    a_("- El análisis de código es por patrones: un hallazgo es un candidato con localizador y revisión humana; la ausencia de hallazgos no prueba conformidad.")
    a_("- `complete_delivery = false`: falta el conector de dispositivo móvil/escritorio y la revisión humana del mapeo propuesto (`agent_proposed`).")
    return "\n".join(L) + "\n"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    ids = sys.argv[1:] or sorted(p.stem.split("_")[1].upper() for p in (ROOT / "tests" / "validation").glob("scenarios_m*.py"))
    analyses = [load(cid) for cid in ids]
    for a in analyses:
        (OUT / f"{a['id']}.md").write_text(build_dossier(a), encoding="utf-8")
        print("escrito", OUT / f"{a['id']}.md")
    if not sys.argv[1:]:
        (OUT / "CONSOLIDADO.md").write_text(build_consolidado(analyses), encoding="utf-8")
        print("escrito", OUT / "CONSOLIDADO.md")


if __name__ == "__main__":
    main()
