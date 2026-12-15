"""M01: inventario de datos y destinos (SPEC §10)."""
from __future__ import annotations

from itertools import islice

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers import destinations as D
from ..readers import pii
from ..readers.records import SCHEMA_ONLY, FormatError, flatten, records, schema_events
from ..readers.native import NATIVE_LIMIT, read_native
from ..readers.schema import FieldObs, fields_from_doc, parse_doc
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import operator_sdk_table, package_destinations

MAX_RECORDS = 20000
_REF = ("inventario de referencia", "esquemas/OpenAPI")


class M01(ValidationCheck):
    check_id = "M01"
    version = "1.1.0"
    method = "S"
    inputs = ("reference.M01.inventory", "reference.M01.destinations", "reference.M01.data_sources", "reference.PII", "JSON Schema/OpenAPI en repositorio")
    rules = (
        RuleSpec("M01.UNCLASSIFIED_FIELD", "Todo campo observado está catalogado y clasificado.", _REF,
                 human_review="La persona decide si es dato personal, sensible o inferido.",
                 recommendation="Catalogar y clasificar el campo en el inventario."),
        RuleSpec("M01.MISSING_PURPOSE", "Todo campo catalogado declara finalidad.", _REF,
                 recommendation="Asociar una finalidad aprobada al campo."),
        RuleSpec("M01.MISSING_OWNER", "Todo campo catalogado declara dueño.", _REF,
                 recommendation="Asignar responsable del dato."),
        RuleSpec("M01.UNREGISTERED_DESTINATION", "Todo destino observado está registrado.", ("destinos de referencia", "código/config")),
        RuleSpec("M01.CHANGE_DECISION_MISSING", "Todo campo o destino marcado como nuevo o modificado referencia la decisión que aprobó el cambio.", _REF, optional=True,
                 extension="G18; la propuesta pide clasificar los campos y destinos nuevos con fin, dueño y decisión",
                 human_review="La validez de la decisión referenciada la determina una persona.", recommendation="Añadir `decision_ref` al elemento cambiado."),
        RuleSpec("M01.INVENTORY_METADATA_INCOMPLETE", "Cada campo del inventario consigna los metadatos que fija el operador (origen, necesidad, destinatario, conservación...).", ("reference.M01.inventory", "reference.M01.inventory_required_fields"), optional=True,
                 extension="SPEC §29 F03.I01 (origen, clasificación, necesidad, finalidad, destinatario y conservación)", human_review="Necesidad y clasificación se revisan por persona."),
        RuleSpec("M01.FIELD_REMOVED", "Un campo catalogado ausente se revisa como eliminación.", _REF, optional=True),
        RuleSpec("M01.FIELD_TYPE_CHANGED", "El tipo observado coincide con el catalogado.", _REF, optional=True),
        RuleSpec("M01.PII_UNCATALOGED", "Todo campo con PII candidata en las fuentes de datos declaradas está en el inventario.",
                 ("reference.PII", "reference.M01.data_sources", "reference.M01.inventory"),
                 human_review="La persona decide si es dato personal, sensible o inferido; un patrón no lo determina.",
                 recommendation="Catalogar y clasificar el campo en el inventario.", optional=True),
        RuleSpec("M01.UNREGISTERED_PERMISSION", "Los permisos nativos declarados están aprobados.", ("allowed_permissions", "manifiestos nativos"),
                 human_review="Necesidad y propósito del permiso.", optional=True),
    )

    def _meta(self, ctx: Ctx) -> None:
        req = ctx.ref.get("inventory_required_fields")  # SPEC F03.I01: origen, necesidad, destinatario, conservación...
        if req is None:
            return
        for i in ctx.ref.get("inventory", []):
            key = "/".join(str(i.get(k)) for k in ("component", "operation", "direction", "field_path"))
            ctx.metadata_case("M01.INVENTORY_METADATA_INCOMPLETE", "Cada campo del inventario consigna los metadatos que fija el operador (origen, necesidad, destinatario, conservación...).", key, i,
                              {k: k for k in req}, O.static_inspection, key=key)

    def inspect(self, ctx: Ctx) -> None:
        ref = ctx.ref
        self._meta(ctx)
        files = list(ctx.repo_files())
        inv = {(i["component"], i["operation"], i["direction"], i["field_path"]): i for i in ref.get("inventory", [])}
        dests = ref.get("destinations", [])
        observed = {}
        for rel, data in files:
            low = rel.lower()
            if not low.endswith((".json", ".yaml", ".yml")):
                continue
            doc = parse_doc(low, data)
            if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc or "properties" in doc or "$schema" in doc):
                stem = rel.rsplit("/", 1)[-1].split(".")[0]
                stem = ref.get("component_aliases", {}).get(rel, stem)
                for f in fields_from_doc(rel, doc, stem):
                    observed[f.key] = f
        for f in self._sql_columns(ctx, ref):
            observed[f.key] = f
        ctx.limit("Campos: JSON Schema, OpenAPI, columnas de SQL de esquema declarado en data_sources y, por nombre de campo, modelos de código (paquetes de patrones). " + (D.OPERATOR_SDK_LIMIT if operator_sdk_table(ctx) else D.DECLARED_LIMIT))
        self._code_models(ctx, ref, observed)
        self._payloads(ctx, files, ref, observed)
        if not observed and not inv:
            ctx.case("M01.UNCLASSIFIED_FIELD", S.inconclusive, "Campos observados comparados con inventario",
                     "no se reconoció ningún esquema ni hay inventario de referencia", reason="entradas vacías")
        else:
            self._fields(ctx, inv, observed)
        self._destinations(ctx, files, dests)
        self._native(ctx, files, ref)
        self._pii_fields(ctx, ref)

    def _sql_columns(self, ctx: Ctx, ref: dict) -> list:
        """Columnas vigentes tras reproducir, en el orden declarado, el SQL de esquema de `data_sources`."""
        cols: dict[str, dict[str, tuple[str, str]]] = {}
        for src in ref.get("data_sources", []):
            path = str(src.get("path", ""))
            data = ctx.read_source(src)
            if data is None:
                continue
            try:
                events = schema_events(path, data, typed=True)
            except FormatError:
                continue
            for table, kind, col, dtype in events:
                if kind == "type" and col not in cols.get(table, {}):
                    ctx.case("M01.FIELD_TYPE_CHANGED", S.inconclusive, "columna previa conocida",
                             f"{path}: {table}.{col} sin definición anterior")
                elif kind in {"add", "type"}:
                    cols.setdefault(table, {})[col] = (dtype, f"{path}:{table}.{col}")
                else:
                    cols.get(table, {}).pop(col, None)
        return [FieldObs("sql", table, "store", col, dtype, loc) for table, cs in cols.items() for col, (dtype, loc) in cs.items()]

    def _code_models(self, ctx: Ctx, ref: dict, observed) -> None:
        """Campos de modelos en el código (Pydantic, dataclass, interface TS, clase Dart…) con PII candidata no catalogada."""
        from ..readers.code.observations import is_test_path

        reg = ctx.pii_registry()
        for d in ctx.code_model().dtos:
            if is_test_path(d.locator):
                continue
            path = d.locator.rsplit(":", 1)[0]
            self._candidate(ctx, ref, path, d.model, d.field, d.locator, reg, observed)

    @staticmethod
    def _candidate(ctx, ref, path, model, field, loc, reg, observed):
        link = ref.get("model_bindings", {}).get(f"{path}#{model}", {})
        mapped = link.get("fields", {}).get(field, field)
        key = (link.get("component", path), link.get("operation", model), link.get("direction", "model"), mapped)
        if any(tuple(i.get(k) for k in ("component", "operation", "direction", "field_path")) == key
               for i in ref.get("inventory", [])):
            observed.setdefault(key, FieldObs(*key, "unknown", loc))
            if pii.keyword_for(field, reg):
                ctx.case("M01.PII_UNCATALOGED", S.passed, "campo candidato inventariado",
                         f"{loc} {model}.{field} identificado en inventario", evidence_ids=[loc])
            return
        ctx.case("M01.UNCLASSIFIED_FIELD", S.review_required, "campo inventariado por componente y entidad",
                 f"{loc} {model}.{field} sin vínculo en inventario", evidence_ids=[loc])
        if pii.keyword_for(field, reg):
            ctx.case("M01.PII_UNCATALOGED", S.review_required, "campo candidato inventariado",
                     f"{loc} {model}.{field} candidato por nombre", evidence_ids=[loc])

    def _payloads(self, ctx, files, ref, observed):
        import ast
        from html.parser import HTMLParser
        from ..readers.code.observations import is_test_path
        reg = ctx.pii_registry()

        class Form(HTMLParser):
            name = None
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == "form":
                    self.name = attrs.get("id") or attrs.get("action") or "form"
                elif self.name and tag in {"input", "select", "textarea"} and attrs.get("name"):
                    self_check._candidate(ctx, ref, path, self.name, attrs["name"], f"{path}:{self.getpos()[0]}", reg, observed)
            def handle_endtag(self, tag):
                if tag == "form":
                    self.name = None

        self_check = self
        for path, data in files:
            if is_test_path(path):
                continue
            if path.endswith((".htm", ".html")):
                Form().feed(data.decode("utf8", "replace"))
            if not path.endswith(".py") or not any(x in data for x in (b".send(", b".publish(")):
                continue
            try:
                tree = ast.parse(data)
            except (SyntaxError, ValueError, RecursionError):
                ctx.case("M01.UNCLASSIFIED_FIELD", S.inconclusive, "evento analizable", f"{path} sin analizar")
                continue
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in {"send", "publish"} and len(node.args) >= 2):
                    continue
                topic, payload = node.args[:2]
                loc = f"{path}:{node.lineno}"
                if not (isinstance(topic, ast.Constant) and isinstance(topic.value, str)
                        and isinstance(payload, ast.Dict)):
                    ctx.case("M01.UNCLASSIFIED_FIELD", S.inconclusive, "estructura del evento", f"{loc} evento dinámico")
                    continue
                for k in payload.keys:
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        self._candidate(ctx, ref, path, topic.value, k.value, loc, reg, observed)
                    else:
                        ctx.case("M01.UNCLASSIFIED_FIELD", S.inconclusive, "clave del evento", f"{loc} clave dinámica")

    def _fields(self, ctx: Ctx, inv: dict, observed: dict) -> None:
        bad = False
        compared = 0  # campos catalogados con tipo comparable (catalogado y observado conocidos)
        for k, f in sorted(observed.items()):
            ev = [f.locator]
            if k not in inv:
                bad = True
                ctx.case("M01.UNCLASSIFIED_FIELD", S.review_required, "Campo catalogado y clasificado",
                         f"campo nuevo {'/'.join(k)} ({f.type}) sin catalogar en {f.locator}", evidence_ids=ev)
                continue
            item = inv[k]
            def normalize(t):
                t = str(t).lower()
                return {"int": "integer", "int4": "integer", "bool": "boolean"}.get(t, t) if k[0] == "sql" else t
            if item.get("type") and f.type != "unknown":
                compared += 1
                if normalize(item["type"]) != normalize(f.type):
                    ctx.case("M01.FIELD_TYPE_CHANGED", S.review_required, f"tipo {item['type']}",
                             f"{'/'.join(k)}: observado {f.type} en {f.locator}", evidence_ids=ev)
            if not item.get("classification"):
                bad = True
                ctx.case("M01.UNCLASSIFIED_FIELD", S.failed, "Campo con clasificación", f"{'/'.join(k)} sin clasificación", evidence_ids=ev)
            if not item.get("purpose"):
                ctx.case("M01.MISSING_PURPOSE", S.failed, "Campo con finalidad", f"{'/'.join(k)} sin finalidad", evidence_ids=ev)
            if not item.get("owner"):
                ctx.case("M01.MISSING_OWNER", S.failed, "Campo con dueño", f"{'/'.join(k)} sin dueño", evidence_ids=ev)
            self._decision(ctx, "/".join(k), item, ev)
        removed = sorted(set(inv) - set(observed))
        if inv and not observed:
            # Sin ningún campo observado no se distingue una eliminación de una entrada no reconocida.
            ctx.case("M01.FIELD_REMOVED", S.inconclusive, "Campos catalogados presentes",
                     f"{len(inv)} campo(s) catalogados y ningún campo observado en las fuentes reconocidas", reason="sin observación")
        else:
            for k in removed:
                ctx.case("M01.FIELD_REMOVED", S.review_required, "Campo catalogado presente", f"{'/'.join(k)} catalogado pero no observado")
            if inv and not removed:
                ctx.case("M01.FIELD_REMOVED", S.passed, "Campos catalogados presentes", f"{len(inv)} campo(s) catalogados observados")
        n = len(set(observed) & set(inv))
        if n and not bad:
            ctx.case("M01.UNCLASSIFIED_FIELD", S.passed, "Campos observados catalogados", f"{n} campos coinciden con el inventario")
        for rid, key in (("M01.MISSING_PURPOSE", "purpose"), ("M01.MISSING_OWNER", "owner")):
            if n and not any(c.rule_id == rid for c in ctx.cases):
                ctx.case(rid, S.passed, "Campos con " + key, f"{n} campos catalogados con {key}")
        if compared and not any(c.rule_id == "M01.FIELD_TYPE_CHANGED" for c in ctx.cases):
            ctx.case("M01.FIELD_TYPE_CHANGED", S.passed, "Tipo observado igual al catalogado",
                     f"{compared} campo(s) con tipo catalogado y observado coincidentes")

    @staticmethod
    def _decision(ctx: Ctx, label: str, item: dict, ev: list) -> None:
        """Solo evalúa lo que el operador marca `change_status` new|modified; sin marca no se infiere que el elemento sea nuevo."""
        if item.get("change_status") not in ("new", "modified"):
            return
        if item.get("decision_ref"):
            ctx.case("M01.CHANGE_DECISION_MISSING", S.passed, "cambio con decisión referenciada", f"{label}: {item['change_status']}, decisión {item['decision_ref']} (autenticidad no verificada)", evidence_ids=ev, key=label)
        else:
            ctx.case("M01.CHANGE_DECISION_MISSING", S.review_required, "cambio con decisión referenciada", f"{label}: {item['change_status']} sin decision_ref", evidence_ids=ev, key=label)

    def _destinations(self, ctx: Ctx, files, dests) -> None:
        obs = D.find_destinations(files, ctx.ref.get("ignore_hosts", []), builtin_sdk=not operator_sdk_table(ctx))
        known = [d["destination_key"] for d in dests]
        seen = {}
        for o in obs:
            seen.setdefault(o.destination_key, o)
        for key, o in sorted(seen.items()):
            if not D.matches(key, known):
                ctx.case("M01.UNREGISTERED_DESTINATION", S.review_required, "Destino registrado con finalidad y dueño",
                         f"destino {key} sin registrar en {o.locator}", evidence_ids=[o.locator])
        for dest, pkg, loc in package_destinations(ctx):
            if not any(D.matches(dest, [k]) or D.matches(k, [dest]) for k in known) and dest not in seen:
                seen[dest] = None
                ctx.case("M01.UNREGISTERED_DESTINATION", S.review_required, "Destino registrado con finalidad y dueño",
                         f"destino {dest} (paquete {pkg}, según M10.sdk_table) sin registrar en {loc}", evidence_ids=[loc])
        for d in dests:
            if not d.get("purpose"):
                ctx.case("M01.MISSING_PURPOSE", S.failed, "Destino con finalidad", f"destino {d['destination_key']} sin finalidad")
            if not d.get("owner"):
                ctx.case("M01.MISSING_OWNER", S.failed, "Destino con dueño", f"destino {d['destination_key']} sin dueño")
            self._decision(ctx, f"destino {d['destination_key']}", d, [])
        if seen or dests:
            if not any(c.rule_id == "M01.UNREGISTERED_DESTINATION" for c in ctx.cases):
                ctx.case("M01.UNREGISTERED_DESTINATION", S.passed, "Destinos observados registrados",
                         f"{len(seen)} destino(s) observados, todos registrados")
        else:
            ctx.case("M01.UNREGISTERED_DESTINATION", S.inconclusive, "Destinos observados registrados",
                     "no se reconoció ningún destino ni hay destinos de referencia", reason="entradas vacías")

    def _pii_fields(self, ctx: Ctx, ref: dict) -> None:
        """Descubre campos con PII candidata en fuentes de datos declaradas y los coteja con el inventario."""
        sources = ref.get("data_sources", [])
        if not sources:
            return
        reg = ctx.pii_registry()
        if reg.empty:
            ctx.case("M01.PII_UNCATALOGED", S.inconclusive, "patrones de PII aportados por el operador",
                     "hay data_sources pero la referencia no aporta reference.PII", reason="sin criterios de PII")
            return
        inventory = {(i["component"], i["operation"], i["direction"], i["field_path"])
                     for i in ref.get("inventory", [])}
        ctx.limit(f"Descubrimiento de PII: hasta {MAX_RECORDS} registros por fuente, sólo patrones y palabras clave de reference.PII; "
                  "sin coincidencias no prueba ausencia de datos personales.")
        for src in sources:
            sid, path = str(src.get("source_id", "?")), str(src.get("path", ""))
            local = src.get("origin") == "repository"
            origin = O.static_inspection if local else O.provided_report
            ev = [f"repo:{path}" if local else ctx.evidence_id(path)]
            data = ctx.read_source(src)
            if data is None:
                ctx.case("M01.PII_UNCATALOGED", S.inconclusive, "fuente de datos disponible", f"{sid}: sin archivo {path}", origin, ev,
                         reason="fuente ausente", key=sid)
                continue
            try:
                recs = list(islice(records(path, data), MAX_RECORDS + 1))
            except FormatError as err:
                ctx.case("M01.PII_UNCATALOGED", S.inconclusive, "fuente legible", f"{sid}: {err}", origin, ev, reason=str(err), key=sid)
                continue
            if not recs and path.lower().endswith(".sql") and schema_events(path, data, typed=True):
                # Una migración que solo modifica tipos o elimina columnas no contiene filas.
                continue
            if not recs or len(recs) > MAX_RECORDS:
                ctx.case("M01.PII_UNCATALOGED", S.inconclusive, "fuente con registros y cobertura completa",
                         f"{sid}: fuente vacía, no interpretada o truncada al límite {MAX_RECORDS}",
                         origin, ev, reason="cobertura parcial", key=sid)
                if not recs:
                    continue
            fields: dict[tuple, dict] = {}
            for rec in recs[:MAX_RECORDS]:
                prefix = (src.get("component", "sql" if rec.table else "db"),
                          rec.table or src.get("operation", "export" if len(sources) == 1 else sid),
                          src.get("direction", "store" if rec.table else "data"))
                for fname, val in flatten(rec.fields):
                    d = fields.setdefault((*prefix, fname), {"types": {}, "rows": 0, "first": rec.locator})
                    kw = pii.keyword_for(fname, reg)
                    if kw:
                        d["types"].setdefault(kw.pii_type, "nombre de campo")
                    if val is SCHEMA_ONLY or val is None or val == "":
                        continue
                    for h in pii.detect(str(val), reg, context=fname):
                        d["types"][h.pii_type] = "valor validado" if h.validated else "valor (patrón)"
                    d["rows"] += 1
            found = 0
            for field_key, d in sorted(fields.items()):
                if not d["types"] or field_key in inventory:
                    continue
                found += 1
                fname = ".".join(field_key)
                how = ", ".join(f"{t} ({m})" for t, m in sorted(d["types"].items()))
                ctx.case("M01.PII_UNCATALOGED", S.review_required, "campo con PII candidata catalogado en el inventario",
                         f"{sid}: campo {fname} con {how} no está en el inventario (primer registro {d['first']})",
                         origin, ev + [d["first"]], key=f"{sid}-{fname}")
            if not fields:
                ctx.case("M01.PII_UNCATALOGED", S.inconclusive, "campos interpretables", f"{sid}: sin columnas", origin, ev, key=sid)
            elif not found and len(recs) <= MAX_RECORDS:
                ctx.case("M01.PII_UNCATALOGED", S.passed, "campos con PII candidata catalogados",
                         f"{sid}: {len(fields)} campo(s) examinados, sin candidatos fuera del inventario (no prueba que no haya datos personales)", origin, ev, key=sid)

    def _native(self, ctx: Ctx, files, ref) -> None:
        perms = [o for o in read_native(files) if o.kind == "permission"]
        if not perms:
            return
        ctx.limit(NATIVE_LIMIT)
        allowed = set(ref.get("allowed_permissions", []))
        for p in perms:
            approved = p.key in allowed
            ctx.case("M01.UNREGISTERED_PERMISSION", S.passed if approved else S.review_required,
                     "Permiso aprobado", f"permiso {p.key} {'aprobado' if approved else 'no aprobado'} en {p.locator}",
                     evidence_ids=[p.locator], native=p)


register(M01())
