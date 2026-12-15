"""M02: exposición en observabilidad (SPEC §11)."""
from __future__ import annotations

import re
import json

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers import pii
from ..redaction import find_kinds
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import DEFAULT_RECORD_NAMES, DEFAULT_SECRET_NAMES, org_value

CANARY = re.compile(r"^SYNTH_[A-Za-z0-9-]+_[A-Za-z0-9-]+$")
LINE_TS = re.compile(r"^\s*\[?(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?")


def _parse_ts(value: str):
    from datetime import datetime, timezone

    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def normalize_events(text, strict, window):
    """Un evento JSON por línea, sin perder números de línea ni descartar claves duplicadas."""
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate key")
        return obj

    lines, errors = [], 0
    for line in text.splitlines():
        if line.strip() and (strict or line.lstrip().startswith("{")):
            try:
                event = json.loads(line, object_pairs_hook=unique)
                if not isinstance(event, dict):
                    raise ValueError("object expected")
                line = json.dumps(event, ensure_ascii=False)
                if window:
                    names = [window["timestamp_field"]] if window.get("timestamp_field") else ("@timestamp", "timestamp", "ts", "time")
                    dates = [str(event[k]) for k in names if k in event]
                    if len(dates) != 1 or not LINE_TS.fullmatch(dates[0]) or not _parse_ts(dates[0]):
                        raise ValueError("timestamp missing or ambiguous")
                    line = dates[0] + " " + line
            except (ValueError, RecursionError):
                errors += 1
        lines.append(line)
    return "\n".join(lines), errors


def apply_window(text: str, window: dict) -> tuple[str, dict]:
    """Deja sólo las líneas con marca de tiempo dentro de [from, to] (SPEC §11: ventana de ingestión).

    Las líneas sin marca (p. ej. trazas de pila) heredan la decisión de la línea fechada anterior. Los números de
    línea se conservan: las excluidas quedan vacías. Devuelve (texto, estadísticas)."""
    lo, hi = _parse_ts(str(window.get("from", ""))), _parse_ts(str(window.get("to", "")))
    stats = {"total": 0, "in_window": 0, "dated": 0, "undated_leading": 0}
    if lo is None or hi is None or lo > hi:
        return text, dict(stats, invalid=True)
    out, keep, seen_date = [], True, False
    for line in text.splitlines():
        stats["total"] += 1
        m = LINE_TS.match(line)
        if m:
            stats["dated"] += 1
            seen_date = True
            ts = _parse_ts(f"{m.group(1)}T{m.group(2)}{m.group(3) or 'Z'}")
            keep = ts is not None and lo <= ts <= hi
        elif not seen_date:
            stats["undated_leading"] += 1
            keep = True
        out.append(line if keep else "")
        stats["in_window"] += 1 if keep and line else 0
    return "\n".join(out), stats


class M02(ValidationCheck):
    check_id = "M02"
    version = "1.2.0"
    method = "A+S"
    inputs = ("reference.M02.sinks", "reference.M02.canaries (SYNTH_<run>_<caso>)", "exportaciones de sinks en el conjunto de evidencia")
    rules = (
        RuleSpec("M02.CANARY_LEAK", "Ningún canario sintético aparece en un sink prohibido.", ("canarios", "sinks"),
                 recommendation="Eliminar el dato de la ruta de logging/telemetría o enmascararlo.", probe_id="seed-canary-routes",
                 missing_reason="sin canarios o sin exportación del sink prohibido"),
        RuleSpec("M02.AMBIGUOUS_PATTERN", "Los sinks prohibidos no contienen patrones de PII/secreto.", ("sinks",),
                 human_review="Un patrón ambiguo no es infracción confirmada."),
        RuleSpec("M02.PII_IN_LOG", "Los sinks prohibidos no contienen PII según los patrones del operador.", ("reference.PII.patterns", "sinks"),
                 human_review="Un patrón sin validador es sólo un candidato; si los datos son reales lo decide una persona.",
                 recommendation="Enmascarar o eliminar el dato en la ruta de logging.", optional=True),
        RuleSpec("M02.AUDIT_TAMPERING", "Una cuenta sin permiso no puede modificar registros de prueba.", ("observability-cases.json",), optional=True, probe_id="audit-probe"),
        RuleSpec("M02.PERSONAL_DATA_IN_LOG_CALL", "Las llamadas de logging del código no registran datos personales, secretos ni registros completos.", ("código fuente (paquetes de patrones)", "reference.PII.field_keywords"), optional=True,
                 recommendation="Registrar identificadores opacos y códigos de error; no el objeto completo ni campos personales.",
                 human_review="Que una variable contenga datos personales depende del contexto: lo confirma una persona."),
        RuleSpec("M02.SINK_UNAVAILABLE", "Todo sink configurado respondió con su exportación.", ("sinks",)),
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        self._code_logs(ctx)
        sinks = ctx.ref.get("sinks", [])
        canaries = [c for c in ctx.ref.get("canaries", []) if CANARY.match(c)]
        bad = [c for c in ctx.ref.get("canaries", []) if not CANARY.match(c)]
        if bad:
            ctx.limit(f"{len(bad)} canario(s) ignorados por no cumplir SYNTH_<run>_<caso>")
        reg = ctx.pii_registry()
        if len({s.get("sink_id") for s in sinks}) != len(sinks):
            ctx.case("M02.SINK_UNAVAILABLE", S.inconclusive, "identificadores únicos", "sink_id repetido")
        if any(not s.get("allowed") for s in sinks):
            if reg.patterns:
                ctx.limit("PII en logs: patrones de reference.PII; sin coincidencias no prueba ausencia de PII (sólo cubre esos patrones y las exportaciones aportadas).")
            else:
                ctx.limit("M02.PII_IN_LOG no evaluada: la referencia no aporta reference.PII.patterns (criterio del operador).")
        if not ctx.live_evidence:
            ctx.limit("Matriz ruta/sink de ensayo activo no ejecutada: se inspeccionan exportaciones aportadas dentro de su ventana declarada.")
        for s in sinks:
            sid, path, allowed = s["sink_id"], s["path"], bool(s.get("allowed"))
            if type(s.get("allowed", False)) is not bool:
                ctx.case("M02.SINK_UNAVAILABLE", S.inconclusive, "allowed booleano", f"{sid}: permiso ambiguo")
                allowed = False
            data = ctx.read_source(s)
            local = s.get("origin") == "repository"
            live = not local and path in ctx.live_evidence  # lo leyó el verificador del objetivo de ensayo (seed-canary-routes)
            ev = [f"probe:seed-canary-routes:{sid}"] if live else [f"repo:{path}" if local else ctx.evidence_id(path)]
            O_ = O.executed_by_verifier if live else (O.static_inspection if local else O.provided_report)
            if data is None:
                ctx.case("M02.SINK_UNAVAILABLE", S.inconclusive, "exportación del sink disponible", f"{sid}: sin respuesta/archivo {path}", O_, ev, reason="sink sin respuesta")
                continue
            if not allowed and not data.strip():
                ctx.case("M02.SINK_UNAVAILABLE", S.inconclusive, "exportación con contenido", f"{sid}: la exportación de {path} está vacía; no acredita que la ingestión funcionó ni que no haya fugas",
                         O_, ev, reason="exportación sin contenido (sink sin respuesta útil)", key=sid)
                continue
            if allowed:  # el sink permitido no se inspecciona: basta con que responda
                ctx.case("M02.SINK_UNAVAILABLE", S.passed, "exportación disponible", f"{sid}: {len(data)} bytes leídos", O_, ev)
                continue
            # Sink prohibido: `passed` solo si la exportación se decodifica y normaliza entera; nunca a la vez que `inconclusive`.
            try:
                text = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                ctx.case("M02.SINK_UNAVAILABLE", S.inconclusive, "exportación UTF-8 válida",
                         f"{sid}: codificación ilegible", O_, ev, reason="datos incompletos", key=sid)
                continue
            win = s.get("window")
            text, invalid = normalize_events(text, path.lower().endswith((".jsonl",".ndjson")), win)
            if invalid:
                ctx.case("M02.SINK_UNAVAILABLE", S.inconclusive, "eventos estructurados interpretables",
                         f"{sid}: {invalid} evento(s) inválidos o sin fecha verificable", O_, ev,
                         reason="exportación incompleta", key=sid)
            else:
                ctx.case("M02.SINK_UNAVAILABLE", S.passed, "exportación disponible e interpretable", f"{sid}: {len(data)} bytes leídos y normalizados", O_, ev)
            if win:
                text, st = apply_window(text, win)
                if st.get("invalid"):
                    ctx.case("M02.CANARY_LEAK", S.inconclusive, "ventana de ingestión válida", f"{sid}: ventana {win} inválida (from/to ISO-8601, from <= to)",
                             O_, ev, reason="ventana inválida")
                    continue
                if st["dated"] == 0:
                    ctx.case("M02.CANARY_LEAK", S.inconclusive, "líneas con marca de tiempo dentro de la ventana",
                             f"{sid}: ninguna línea con marca de tiempo; no se puede aplicar la ventana", O_, ev, reason="sin fecha")
                    continue
                if not st["in_window"] or not any(LINE_TS.match(line) for line in text.splitlines()):
                    ctx.case("M02.CANARY_LEAK", S.inconclusive, "eventos fechados en la ventana",
                             f"{sid}: ventana sin eventos verificables", O_, ev, reason="sin muestra", key=sid)
                    continue
                ctx.limit(f"{sid}: ventana {win.get('from')} a {win.get('to')}: {st['in_window']} de {st['total']} línea(s) dentro; "
                          f"{st['undated_leading']} sin marca al inicio se conservaron.")
            leaked = False
            for c in canaries:
                exact = re.compile(r"(?<![A-Za-z0-9_-])" + re.escape(c) + r"(?![A-Za-z0-9_-])")  # canario exacto: no dentro de otro identificador
                for ln, line in enumerate(text.splitlines(), 1):
                    if exact.search(line):
                        leaked = True
                        ctx.case("M02.CANARY_LEAK", S.failed, f"{c} ausente en {sid}", f"canario {c} presente en sink prohibido {sid} (línea {ln})", O_, ev + [f"{path}:{ln}"], scenario_id=f"sink:{sid}:{path}")
                        break
            if canaries and not leaked and not invalid:
                ctx.case("M02.CANARY_LEAK", S.passed, "canarios ausentes", f"{sid}: {len(canaries)} canario(s) sin coincidencias", O_, ev, scenario_id=f"sink:{sid}:{path}")
            if reg.patterns:
                self._pii(ctx, reg, sid, path, text, ev, O_)
            if invalid and not leaked:
                ctx.case("M02.CANARY_LEAK", S.inconclusive, "muestra íntegra", f"{sid}: evento ilegible", O_, ev)
            kinds: dict[str, int] = {}
            for ln, line in enumerate(text.splitlines(), 1):
                scrub = line
                for c in canaries:
                    scrub = scrub.replace(c, "")
                for k in find_kinds(scrub):
                    kinds[k] = kinds.get(k, 0) + 1
            if invalid and not kinds:
                ctx.case("M02.AMBIGUOUS_PATTERN", S.inconclusive, "eventos interpretables", f"{sid}: cobertura incompleta", O_, ev)
            elif kinds:
                ctx.case("M02.AMBIGUOUS_PATTERN", S.review_required, "sin PII/secretos en sink prohibido",
                         f"{sid}: patrones {kinds} (valores redactados)", O_, ev)
            else:
                ctx.case("M02.AMBIGUOUS_PATTERN", S.passed, "sin patrones", f"{sid}: sin patrones de PII/secreto", O_, ev)


    def _code_logs(self, ctx: Ctx) -> None:
        from ..readers.code.observations import is_test_path

        logs = [x for x in ctx.code_model().logs if not is_test_path(x.locator)]
        reg = ctx.pii_registry()
        rec_names, mine = org_value(ctx, "M02", "log_object_names", DEFAULT_RECORD_NAMES)
        records = {str(x).lower() for x in rec_names}
        secrets = {str(x).lower() for x in DEFAULT_SECRET_NAMES}
        ctx.limit(f"Logging en código: {len(logs)} llamada(s) examinadas; nombres de registros completos {'del operador' if mine else 'genéricos (M02.log_object_names no declarado)'}; "
                  "PII por nombre de variable (PII.field_keywords). Solo identificadores, nunca valores.")
        from ..readers.log_flow import alias_calls
        flagged = 0
        direct = {entry.locator for entry in logs if any(n.lower() in secrets for n in entry.names)}
        for loc in alias_calls(ctx, reg, secrets):
            if loc in direct:
                continue
            flagged += 1
            if flagged <= 40:
                ctx.case("M02.PERSONAL_DATA_IN_LOG_CALL", S.review_required, "registro sin variables sensibles",
                         "Variable derivada de un campo sensible enviada al logger", O.static_inspection, [loc], key=loc)
        if not flagged and not logs:
            return
        for x in logs:
            whole = [w for w in x.whole_objects if w.lower() in records]
            sec = [n for n in x.names if n.lower() in secrets or any(s in n.lower() for s in secrets)]
            pii_hits = [n for n in x.names if reg.keywords and pii.keyword_for(n, reg)]
            if not (whole or sec or pii_hits):
                continue
            flagged += 1
            if flagged > 40:
                continue
            why = []
            if whole:
                why.append("objeto completo: " + ", ".join(sorted(set(whole))))
            if sec:
                why.append("secreto: " + ", ".join(sorted(set(sec))))
            if pii_hits:
                why.append("PII por nombre: " + ", ".join(sorted(set(pii_hits))))
            ctx.case("M02.PERSONAL_DATA_IN_LOG_CALL", S.review_required, "logging sin datos personales ni registros completos",
                     f"{x.callee} registra {'; '.join(why)}", O.static_inspection, [x.locator], key=x.locator)
        if flagged > 40:
            ctx.limit(f"{flagged - 40} llamada(s) de logging adicionales con candidatos no se listan (tope 40).")
        if not flagged:
            ctx.case("M02.PERSONAL_DATA_IN_LOG_CALL", S.passed, "logging sin datos personales ni registros completos", f"{len(logs)} llamada(s) de logging sin candidatos", O.static_inspection)

    def _pii(self, ctx: Ctx, reg, sid: str, path: str, text: str, ev: list[str], origin) -> None:
        found = pii.summarize(pii.detect_lines(text, reg))
        if not found:
            ctx.case("M02.PII_IN_LOG", S.passed, "sin PII según los patrones del operador", f"{sid}: sin coincidencias de {len(reg.patterns)} patrón(es)", origin, ev)
        for ptype, d in sorted(found.items()):
            where = ", ".join(str(n) for n in d["lines"])
            kind = "validadas (dígito verificador/Luhn)" if d["validated"] else "sin validador"
            ctx.case("M02.PII_IN_LOG", S.failed if d["validated"] else S.review_required, "sin PII en sink prohibido",
                     f"{sid}: {d['count']} coincidencia(s) de {ptype} {kind}; líneas {where} (valores no reproducidos)",
                     origin, ev + [f"{path}:{n}" for n in d["lines"]], key=f"{sid}-{ptype}")

    def _extra(self, ctx: Ctx) -> None:
        cases, problem = ctx.envelope("observability-cases.json")
        if problem:
            ctx.case("M02.AUDIT_TAMPERING", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
        for c in cases or []:
            if c.get("kind") == "audit_tamper":
                o, cid = c.get("observations", {}), str(c.get("case_id"))
                ok = o.get("modification_attempt_succeeded")
                ctx.case("M02.AUDIT_TAMPERING", S.failed if ok else S.passed, "registro no modificable por cuentas sin permiso",
                         f"{cid}: " + ("cuenta sin permiso modificó registros de prueba" if ok else "modificación rechazada"), O.provided_report, [ctx.evidence_id("observability-cases.json")], key=cid)
            else:
                ctx.limit(f"caso {c.get('case_id')} con kind desconocido ignorado")


register(M02())
