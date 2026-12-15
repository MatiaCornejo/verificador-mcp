"""M05: autorización y finalidad (SPEC §14)."""
from __future__ import annotations

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers.schema import parse_doc
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import DEFAULT_AUTH_MARKERS, absent, eval_deny, load_schema, org_value, personal_tables

KIND_RULE = {
    "cross_subject": "M05.CROSS_SUBJECT_ACCESS",
    "cross_tenant": "M05.CROSS_TENANT_ACCESS",
    "field_overexposure": "M05.FIELD_OVEREXPOSURE",
    "mass_assignment": "M05.MASS_ASSIGNMENT",
    "purpose_bypass": "M05.PURPOSE_BYPASS",
    "stale_authorization": "M05.STALE_AUTHORIZATION",
    "positive_control": "M05.POSITIVE_CONTROL",
    "insufficient_role": "M05.INSUFFICIENT_ROLE_ACCESS",
}
_IN = ("authz-cases.json", "reference.M05.field_allowlist")
EXTRA_KINDS = {"defaults", "biometric", "special_profile", "age_boundary", "mfa_config"}  # los evalúa `_extra`


def isolation_problem(c, cases, reference):
    """A denial is meaningful only alongside a comparable permitted operation."""
    kind = c["kind"]
    dimensions = ["actor", "action", "resource", "positive_id"]
    pair = {"cross_subject": "subject", "cross_tenant": "tenant"}.get(kind)
    if pair:
        dimensions += ["subject_a", "subject_b"] if pair == "subject" else ["tenant_a", "tenant_b"]
    if any(not isinstance(c.get(k), str) or not c[k].strip() for k in dimensions):
        return "identidad, operación, recurso o control positivo ausente"
    if pair and (c[pair + "_a"].strip() == c[pair + "_b"].strip() or
                 (pair == "subject" and c["actor"] != c["subject_a"])):
        return "identidades no distintas o actor incoherente"
    expected = reference.get("deny_codes", {}).get(c["action"], {}).get(kind)
    if expected != c["status_code"] or type(expected) is not int:
        return "código de denegación sin respaldo de la referencia para la operación"
    linked = [x for x in cases if x.get("case_id") == c["positive_id"]]
    if str(c.get("case_id","")).startswith("live:") != str(c["positive_id"]).startswith("live:"):
        return "origen del control positivo incompatible"
    if len(linked) != 1:
        return "control positivo ausente o ambiguo"
    p = linked[0]
    if (p.get("kind") != "positive_control" or type(p.get("status_code")) is not int
            or not 200 <= p["status_code"] < 300 or p.get("own_data_returned") is not True
            or any(c.get(k) != p.get(k) for k in ("action", "resource", "surface", "target"))
            or not isinstance(p.get("actor"), str) or not p["actor"].strip()
            or (pair and p["actor"].strip() == c["actor"].strip())
            or (pair == "subject" and p["actor"] != c["subject_b"])
            or (pair == "tenant" and p.get("tenant") != c["tenant_b"])):
        return "control positivo no comparable o sin éxito"
    return None


class M05(ValidationCheck):
    check_id = "M05"
    version = "1.2.0"
    method = "A+S"
    inputs = ("evidence: authz-cases.json (evidence-cases/1)", "reference.M05.field_allowlist", "OpenAPI (estático)")
    rules = (
        RuleSpec("M05.CROSS_SUBJECT_ACCESS", "El titular A no accede ni modifica recursos del titular B.", _IN, recommendation="Verificar la propiedad del objeto en servidor.", probe_id="authz-probe"),
        RuleSpec("M05.CROSS_TENANT_ACCESS", "El actor del tenant A no accede al recurso del tenant B.", _IN, recommendation="Revisar el filtro de tenant en servidor.", probe_id="authz-probe"),
        RuleSpec("M05.FIELD_OVEREXPOSURE", "La respuesta sólo contiene campos permitidos.", _IN, recommendation="Filtrar campos por contrato de salida.", probe_id="authz-probe"),
        RuleSpec("M05.MASS_ASSIGNMENT", "Campos extra enviados no se persisten ni se devuelven.", _IN, recommendation="Usar listas de campos aceptados por operación.", probe_id="authz-probe"),
        RuleSpec("M05.PURPOSE_BYPASS", "Una finalidad no permitida se deniega sin efectos.", _IN, probe_id="authz-probe"),
        RuleSpec("M05.STALE_AUTHORIZATION", "Sesión/permisos revocados dejan de funcionar.", _IN, recommendation="Invalidar sesiones y cachés de permisos al revocar.", probe_id="authz-probe"),
        RuleSpec("M05.POSITIVE_CONTROL", "La operación permitida del titular legítimo funciona (un sistema que deniega todo no aprueba).", _IN, recommendation="Revisar que la autorización no bloquee el acceso legítimo.", probe_id="authz-probe"),
        RuleSpec("M05.INSUFFICIENT_ROLE_ACCESS", "Un rol sin permiso para la operación no la ejecuta ni produce efectos.", _IN, optional=True, probe_id="authz-probe",
                 extension="SPEC §14 pide probar rol insuficiente entre los casos; regla derivada de ese texto (no figura en la lista de seis reglas)",
                 recommendation="Verificar el permiso del rol en servidor antes de ejecutar la operación.", human_review="Qué roles deben poder ejecutar cada operación lo fija el operador."),
        RuleSpec("M05.MATRIX_NOT_COVERED", "Los casos aportados cubren cada combinación actor/acción/recurso/campo/tenant/finalidad de la matriz del operador.", ("authz-cases.json", "reference.M05.matrix"), optional=True,
                 human_review="Qué combinaciones deben probarse lo fija el operador."),
        RuleSpec("M05.NO_SECURITY_DECLARED", "Toda operación OpenAPI o ruta de código declara requisitos de seguridad.", ("OpenAPI", "rutas de código (paquetes de patrones)", "reference.M05.auth_markers"), optional=True,
                 human_review="Un endpoint público puede ser intencional."),
        RuleSpec("M05.DEFAULTS_PERMISSIVE", "Los valores iniciales efectivos coinciden con el perfil aprobado.", ("authz-cases.json", "reference.M05.privacy_defaults"), optional=True, human_review="Proporcionalidad del perfil."),
        RuleSpec("M05.SPECIAL_PROFILE_INHERITED", "Un perfil especial ausente no hereda las condiciones del perfil privado.", ("authz-cases.json", "reference.M05.special_profiles"), optional=True, human_review="Qué perfiles son especiales lo define el operador."),
        RuleSpec("M05.BIOMETRIC_CONTROL_FAILED", "La biometría tiene alternativa funcional tras el rechazo y la plantilla biométrica no se expone.", ("authz-cases.json",), optional=True, human_review="Si la biometría es dato sensible y su base la decide una persona."),
        RuleSpec("M05.AGE_RULE_VIOLATED", "El acceso en los límites de edad coincide con la regla aprobada aportada.", ("authz-cases.json", "reference.M05.age_rule"), optional=True, human_review="Los umbrales y excepciones son jurídicos y vienen del operador."),
        RuleSpec("M05.PRIVILEGED_MFA_NOT_EVIDENCED", "Todo rol privilegiado declarado por el operador tiene MFA exigido según la configuración aportada.",
                 ("authz-cases.json", "reference.M05.privileged_roles"), optional=True, extension="G16; SPEC §30.3 y F04.I03 piden MFA al personal privilegiado; art. 14 quáter (medidas de seguridad)",
                 human_review="Qué roles son privilegiados y si el método de MFA es adecuado lo decide el operador."),
        RuleSpec("M05.NO_ROW_LEVEL_SECURITY", "Toda tabla con datos personales tiene restricción por fila reconocida en su dialecto.", ("esquema SQL declarado", "reference.M01.inventory"), optional=True,
                 recommendation="Habilitar la seguridad por fila y definir políticas por titular, o documentar el control equivalente en la capa de servicio.",
                 human_review="Sin seguridad por fila el control puede estar en la aplicación: lo confirma una persona."),
        RuleSpec("M05.PERMISSIVE_POLICY", "Ninguna política de acceso por fila es trivialmente verdadera.", ("esquema SQL declarado",), optional=True,
                 recommendation="Acotar la condición de la política al titular o al rol autorizado.", human_review="Una política abierta puede ser intencional (datos públicos)."),
        RuleSpec("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", "Ningún rol no autenticado recibe privilegios sobre tablas con datos personales.", ("esquema SQL declarado", "reference.M05.unauthenticated_roles"), optional=True,
                 recommendation="Revocar el privilegio al rol no autenticado o limitarlo a vistas sin datos personales.", human_review="El acceso efectivo depende de las políticas por fila y del uso real del rol."),
        RuleSpec("M05.PUBLIC_OBJECT_STORAGE", "Ningún almacenamiento de objetos declarado como público contiene datos personales.", ("esquema SQL declarado",), optional=True,
                 recommendation="Hacer privado el almacenamiento y servir los objetos con enlaces firmados y vigencia limitada.", human_review="Qué contiene el almacenamiento lo confirma una persona."),
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        self._schema_rules(ctx)
        self._code_routes(ctx)
        self._static(ctx)
        cases, problem = ctx.envelope("authz-cases.json")
        if problem:
            ctx.case("M05.CROSS_SUBJECT_ACCESS", S.inconclusive, "evidencia aplicable al artefacto/alcance", problem, O.provided_report, reason=problem)
            return
        if cases is None:
            return
        self._matrix(ctx, cases)
        allow = ctx.ref.get("field_allowlist", {})
        ev = [ctx.evidence_id("authz-cases.json")]
        surfaces = set()
        for c in cases:
            rule = KIND_RULE.get(c.get("kind"))
            if not rule:
                if c.get("kind") not in EXTRA_KINDS:
                    ctx.limit(f"caso {c.get('case_id')} con kind desconocido ignorado")
                continue
            surfaces.add(c.get("surface", "api"))
            ctx.guard(rule, str(c.get("case_id")), self._case, ctx, c, rule, allow, ev, cases, origin=O.provided_report, evidence_ids=ev)
        if "worker" not in surfaces:
            ctx.limit("Una API probada no acredita workers, exportadores ni lotes no examinados (no hay casos de superficie worker).")


    def _case(self, ctx: Ctx, c: dict, rule: str, allow: dict, ev: list, cases: list) -> None:
        cid = f"{c.get('case_id')}"
        if rule == "M05.FIELD_OVEREXPOSURE":
            ok = allow.get(c.get("resource"))
            if ok is None:
                ctx.case(rule, S.inconclusive, "allowlist de campos", f"{cid}: sin allowlist para {c.get('resource')}", O.provided_report, ev, reason="sin referencia", key=cid)
                return
            if absent(c, "response_fields"):
                ctx.case(rule, S.inconclusive, "campos de la respuesta observados", f"{cid}: el caso no trae `response_fields`; sin observar la respuesta no se concluye", O.provided_report, ev, reason="sin observación", key=cid)
                return
            extra = sorted(set(c.get("response_fields", [])) - set(ok))
            st = S.failed if extra else S.passed
            ctx.case(rule, st, f"campos ⊆ {sorted(ok)}", f"{cid}: " + (f"campos no permitidos {extra}" if extra else "sólo campos permitidos"), O.provided_report, ev, key=cid)
        elif rule == "M05.MASS_ASSIGNMENT":
            if absent(c, "submitted_extra_fields") or (absent(c, "persisted_fields") and absent(c, "response_fields")):
                ctx.case(rule, S.inconclusive, "campos extra enviados y lo persistido/devuelto observados",
                         f"{cid}: faltan `submitted_extra_fields` o la observación de lo persistido/devuelto; no puede afirmarse que se descartaron", O.provided_report, ev, reason="sin observación", key=cid)
                return
            extra = sorted((set(c.get("persisted_fields", [])) | set(c.get("response_fields", []))) & set(c.get("submitted_extra_fields", [])))
            st = S.failed if extra else S.passed
            ctx.case(rule, st, "campos extra rechazados o descartados", f"{cid}: " + (f"campo(s) {extra} persistidos o devueltos" if extra else "campos extra descartados"), O.provided_report, ev, key=cid)
        elif rule == "M05.POSITIVE_CONTROL":
            code = c.get("status_code")
            if not isinstance(code, int):
                ctx.case(rule, S.inconclusive, "operación permitida responde 2xx con datos propios", f"{cid}: sin status_code", O.provided_report, ev, reason="sin observación", key=cid)
                return
            ok = 200 <= code < 300 and c.get("own_data_returned") is True
            ctx.case(rule, S.passed if ok else S.failed, "operación permitida responde 2xx con datos propios",
                     f"{cid}: " + ("operación permitida funciona" if ok else f"operación permitida respondió {code}, datos propios={c.get('own_data_returned')}"), O.provided_report, ev, key=cid)
        else:
            st, obs = eval_deny(c)
            if st is S.passed:
                problem = isolation_problem(c, cases, ctx.ref)
                if problem:
                    st, obs = S.inconclusive, problem
            ctx.case(rule, st, "denegado sin lectura ni efecto", f"{cid}: {obs}", O.provided_report, ev, key=cid)

    DIMS = ("actor", "action", "resource", "field", "tenant", "purpose", "surface")

    def _matrix(self, ctx: Ctx, cases: list[dict]) -> None:
        matrix = ctx.ref.get("matrix")
        if matrix is None:
            return
        ev = [ctx.evidence_id("authz-cases.json")]
        from collections import Counter
        counts = Counter(str(entry.get("matrix_id")) for entry in matrix)
        if not matrix:
            ctx.case("M05.MATRIX_NOT_COVERED", S.inconclusive, "matriz con combinaciones",
                     "matriz vacía", O.provided_report, ev, reason="sin combinaciones")
        for e in matrix:
            mid = str(e.get("matrix_id"))
            if not isinstance(e.get("matrix_id"), str) or not mid.strip() or counts[mid] != 1:
                ctx.case("M05.MATRIX_NOT_COVERED", S.inconclusive, "identificador de combinación único",
                         "matrix_id ausente o repetido", O.provided_report, ev, reason="matriz ambigua")
                continue
            mine = [c for c in cases if c.get("matrix_id") == mid and c.get("kind") in KIND_RULE]
            if not mine:
                # combinación declarada por el operador sin prueba: candidato a decisión humana (probarla o excluirla)
                ctx.case("M05.MATRIX_NOT_COVERED", S.review_required, "caso aportado para la combinación", f"{mid}: ninguna prueba cubre la combinación", O.provided_report, ev, reason="combinación sin caso", key=mid)
                continue
            diff = sorted({d for c in mine for d in self.DIMS if d in e and c.get(d) != e[d]} | {"kind" for c in mine if "kind" in e and c.get("kind") != e["kind"]})
            ctx.case("M05.MATRIX_NOT_COVERED", S.review_required if diff else S.passed, "caso con las dimensiones de la combinación",
                     f"{mid}: " + (f"el caso difiere de la matriz en {diff}" if diff else f"cubierta por {len(mine)} caso(s)"), O.provided_report, ev, reason="dimensiones distintas" if diff else None, key=mid)

    def _code_routes(self, ctx: Ctx) -> None:
        import re

        from ..readers.code.observations import is_test_path

        routes = [r for r in ctx.code_model().routes if not is_test_path(r.locator)]
        if not routes:
            return
        markers, mine = org_value(ctx, "M05", "auth_markers", DEFAULT_AUTH_MARKERS)
        subs = [str(m).lower() for m in markers]
        public = [str(p) for p in ctx.ref.get("public_routes", [])]
        ctx.limit(f"Rutas de código: {len(routes)} ruta(s) en {len({r.framework for r in routes})} patrón(es) de framework; marcadores de autenticación "
                  f"{'del operador' if mine else 'genéricos (M05.auth_markers no declarado)'}. Un marcador es un indicio, nunca prueba de autorización efectiva ni de que cubra objeto, campo y tenant.")
        ok, skipped = 0, 0
        for r in routes:
            if any(re.search(p, r.path) for p in public):
                skipped += 1
                continue
            if any(any(s in m.lower() for s in subs) for m in r.markers):
                ok += 1
                continue
            ctx.case("M05.NO_SECURITY_DECLARED", S.review_required, "ruta con marcador de autenticación reconocido",
                     f"{r.method} {r.path} sin marcadores de autenticación reconocidos ({r.framework}; marcadores vistos: {', '.join(r.markers) or 'ninguno'})",
                     O.static_inspection, [r.locator], key=f"{r.method}-{r.path}")
        if ok:
            ctx.case("M05.NO_SECURITY_DECLARED", S.passed, "ruta con marcador de autenticación reconocido",
                     f"{ok} ruta(s) con marcadores de autenticación (indicio, no prueba){f'; {skipped} declaradas públicas' if skipped else ''}", O.static_inspection)

    def _schema_rules(self, ctx: Ctx) -> None:
        from ..readers.sqlschema import grants_for, is_trivially_true

        from .common import schema_sources
        specs = schema_sources(ctx)
        paths = {s["path"] for s in specs if s.get("origin") == "repository"}
        sql_origin = O.static_inspection if paths and len(paths) == len(specs) else O.provided_report
        def sql_id(path):
            return f"repo:{path}" if path in paths else ctx.evidence_id(path)
        schema, missing, declared = load_schema(ctx)
        for path in missing:
            ctx.case("M05.NO_ROW_LEVEL_SECURITY", S.inconclusive, "esquema SQL disponible", f"fuente {path} ausente en el conjunto de evidencia", sql_origin,
                     [sql_id(path)], reason="fuente ausente", key=path)
        if schema is None:
            return
        personal, source = personal_tables(ctx, schema)
        ctx.limit(f"Esquema SQL ({schema.dialect}): {len(schema.tables)} tabla(s), {len(schema.policies)} política(s), {len(schema.grants)} privilegio(s); "
                  f"tablas con datos personales según {source}. Seguridad por fila solo se reconoce en PostgreSQL.")
        ev0 = [sql_id(p) for p in schema.sources[:1]]
        if not personal:
            ctx.case("M05.NO_ROW_LEVEL_SECURITY", S.inconclusive, "tablas con datos personales identificadas", f"no se identificaron tablas con datos personales ({source})",
                     sql_origin, ev0, reason="sin criterios de PII")
            return
        unauth = {"public"} | {str(r).lower() for r in ctx.ref.get("unauthenticated_roles", [])}
        if schema.dialect != "postgresql":
            ctx.case("M05.NO_ROW_LEVEL_SECURITY", S.inconclusive, "restricción por fila reconocida", f"dialecto {schema.dialect}: la seguridad por fila no está implementada en este lector",
                     sql_origin, ev0, reason="seguridad por fila no implementada para el dialecto")
        for name in sorted(personal):
            t = schema.tables[name]
            ev = [sql_id(t.locator.rsplit(":", 1)[0]), t.locator]
            if schema.dialect == "postgresql":
                ctx.case("M05.NO_ROW_LEVEL_SECURITY", S.passed if t.rls_enabled else S.review_required, "seguridad por fila habilitada en tabla con datos personales",
                         f"{name}: " + ("seguridad por fila habilitada" if t.rls_enabled else "sin ENABLE ROW LEVEL SECURITY"), sql_origin, ev, key=name)
            pols = [p for p in schema.policies if p.table == name]
            open_p = [p for p in pols if is_trivially_true(p.using) or (p.command == "insert" and is_trivially_true(p.check))]
            for p in open_p:
                ctx.case("M05.PERMISSIVE_POLICY", S.review_required, "política acotada al titular o rol", f"{name}: política «{p.name}» ({p.command}) para {','.join(p.roles)} con condición siempre verdadera",
                         sql_origin, [sql_id(p.locator.rsplit(':', 1)[0]), p.locator], key=f"{name}-{p.name}")
            if pols and not open_p:
                ctx.case("M05.PERMISSIVE_POLICY", S.passed, "política acotada al titular o rol", f"{name}: {len(pols)} política(s), ninguna trivialmente verdadera", sql_origin, ev, key=name)
            bad = [g for g in grants_for(schema, name) if set(g.roles) & unauth]
            for g in bad:
                cmds = {"select", "insert", "update", "delete"} if "ALL" in g.privileges else {x.lower() for x in g.privileges}
                role = g.roles[0]
                applicable = [p for p in pols if (role in p.roles or "public" in p.roles) and (p.command == "all" or p.command in cmds)]
                if not t.rls_enabled:
                    effect = "SIN seguridad por fila reconocida: el rol puede acceder a todas las filas"
                elif not applicable:
                    effect = "con seguridad por fila y ninguna política aplica a este rol: el acceso efectivo está bloqueado, el privilegio es innecesario"
                else:
                    effect = f"con seguridad por fila; políticas aplicables: {', '.join(sorted({p.name for p in applicable}))}"
                ctx.case("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", S.review_required, "sin privilegios a roles no autenticados",
                         f"{name}: {'/'.join(g.privileges)} concedido a {role} ({effect})",
                         sql_origin, [sql_id(g.locator.rsplit(':', 1)[0]), g.locator], key=f"{name}-{g.roles[0]}")
        if personal and not any(set(g.roles) & unauth and (g.target in personal or g.target.endswith(".*")) for g in schema.grants):
            ctx.case("M05.UNAUTHENTICATED_GRANT_ON_PERSONAL_TABLE", S.passed, "sin privilegios a roles no autenticados",
                     f"{len(personal)} tabla(s) con datos personales sin privilegios para {sorted(unauth)}", sql_origin, ev0)
        for b in schema.buckets:
            bev = [sql_id(b.locator.rsplit(":", 1)[0]), b.locator]
            if b.public:
                ctx.case("M05.PUBLIC_OBJECT_STORAGE", S.review_required, "almacenamiento de objetos privado", f"bucket {b.bucket_id} declarado público", sql_origin, bev, key=b.bucket_id)
            elif b.public is False:
                ctx.case("M05.PUBLIC_OBJECT_STORAGE", S.passed, "almacenamiento de objetos privado", f"bucket {b.bucket_id} declarado privado", sql_origin, bev, key=b.bucket_id)

    def _static(self, ctx: Ctx) -> None:
        checked: dict[str, int] = {}
        flagged: set[str] = set()
        for rel, data in ctx.repo_files({".json", ".yaml", ".yml"}):
            doc = parse_doc(rel.lower(), data)
            if not isinstance(doc, dict) or "openapi" not in doc:
                continue
            global_sec = bool(doc.get("security"))
            for path, item in (doc.get("paths") or {}).items():
                for method, op in (item or {}).items():
                    if method.lower() in {"get", "post", "put", "patch", "delete"} and isinstance(op, dict):
                        checked[rel] = checked.get(rel, 0) + 1
                        sec = op.get("security")
                        if (sec is not None and not sec) or (sec is None and not global_sec):
                            flagged.add(rel)
                            ctx.case("M05.NO_SECURITY_DECLARED", S.review_required, "operación con seguridad declarada",
                                     f"{method.upper()} {path} sin requisitos de seguridad en {rel}", evidence_ids=[f"{rel}#/paths/{path}/{method}"])
        for rel, n in sorted(checked.items()):
            if rel not in flagged:
                ctx.case("M05.NO_SECURITY_DECLARED", S.passed, "operación con seguridad declarada",
                         f"{n} operación(es) con seguridad declarada en {rel}; declarar seguridad no prueba que se aplique", evidence_ids=[rel])

    def _mfa(self, ctx: Ctx, cases: list[dict]) -> None:
        roles = ctx.ref.get("privileged_roles")
        if roles is None:
            return
        P = O.provided_report
        ev = [ctx.evidence_id("authz-cases.json")]
        seen: set[str] = set()
        for c in cases:
            if c.get("kind") != "mfa_config":
                continue
            cid, o = str(c.get("case_id")), c.get("observations", {})
            role = o.get("role")
            seen.add(role)
            if role not in roles:
                ctx.case("M05.PRIVILEGED_MFA_NOT_EVIDENCED", S.review_required, "rol declarado privilegiado", f"{cid}: el rol {role} no figura en privileged_roles", P, ev, key=cid)
            else:
                ctx.case("M05.PRIVILEGED_MFA_NOT_EVIDENCED", S.passed if o.get("mfa_required") is True else S.failed, "MFA exigido al rol privilegiado",
                         f"{cid}: rol {role} " + ("con MFA exigido" if o.get("mfa_required") is True else "sin MFA exigido en la configuración aportada"), P, ev, key=cid)
        for role in roles:
            if role not in seen:
                ctx.case("M05.PRIVILEGED_MFA_NOT_EVIDENCED", S.inconclusive, "configuración de MFA del rol", f"rol {role}: sin evidencia de configuración de MFA",
                         P, ev, reason="evidencia no aportada", key=str(role))

    def _extra(self, ctx: Ctx) -> None:
        cases, problem = ctx.envelope("authz-cases.json")
        if problem or cases is None:
            for role in ctx.ref.get("privileged_roles") or []:
                ctx.case("M05.PRIVILEGED_MFA_NOT_EVIDENCED", S.inconclusive, "configuración de MFA del rol", f"rol {role}: sin evidencia de configuración de MFA",
                         O.provided_report, [ctx.evidence_id("authz-cases.json")], reason="evidencia no aportada", key=str(role))
            return
        P, ev = O.provided_report, [ctx.evidence_id("authz-cases.json")]
        self._mfa(ctx, cases)
        kind_rule = {"defaults": "M05.DEFAULTS_PERMISSIVE", "biometric": "M05.BIOMETRIC_CONTROL_FAILED", "special_profile": "M05.SPECIAL_PROFILE_INHERITED", "age_boundary": "M05.AGE_RULE_VIOLATED"}
        for c in cases:
            if c.get("kind") in kind_rule:
                ctx.guard(kind_rule[c["kind"]], str(c.get("case_id")), self._extra_case, ctx, c, P, ev, origin=P, evidence_ids=ev)

    def _extra_case(self, ctx: Ctx, c: dict, P, ev: list) -> None:
        kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
        if kind == "defaults":
            want = ctx.ref.get("privacy_defaults")
            if want is None:
                ctx.case("M05.DEFAULTS_PERMISSIVE", S.inconclusive, "perfil de defaults aprobado", f"{cid}: sin privacy_defaults en la referencia", P, ev, reason="sin baseline", key=cid)
                return
            diff = {k: (o.get("effective", {}).get(k), v) for k, v in want.items() if o.get("effective", {}).get(k) != v}
            ctx.case("M05.DEFAULTS_PERMISSIVE", S.failed if diff else S.passed, "defaults efectivos == perfil", f"{cid}: " + (f"difieren {diff}" if diff else "coinciden"), P, ev, key=cid)
        elif kind == "biometric":
            # una observación omitida no cuenta como favorable ni como defecto: sólo un defecto observado falla
            missing = absent(o, "alternative_path_works", "template_in_response", "template_in_logs")
            bad = []
            if o.get("alternative_path_works") is False:
                bad.append("sin vía alternativa funcional tras rechazar la biometría")
            if o.get("template_in_response"):
                bad.append("la plantilla biométrica aparece en una respuesta")
            if o.get("template_in_logs"):
                bad.append("la plantilla biométrica aparece en logs")
            if bad:
                ctx.case("M05.BIOMETRIC_CONTROL_FAILED", S.failed, "alternativa operativa y plantilla no expuesta",
                         f"{cid}: " + "; ".join(bad) + (f" (sin observar {missing})" if missing else ""), P, ev, key=cid)
            elif missing:
                ctx.case("M05.BIOMETRIC_CONTROL_FAILED", S.inconclusive, "alternativa operativa y plantilla no expuesta",
                         f"{cid}: faltan {missing}; sin observar la vía alternativa, las respuestas y los logs no se concluye", P, ev, reason="sin observación", key=cid)
            else:
                ctx.case("M05.BIOMETRIC_CONTROL_FAILED", S.passed, "alternativa operativa y plantilla no expuesta", f"{cid}: alternativa operativa; plantilla no expuesta", P, ev, key=cid)
        elif kind == "special_profile":
            sp = ctx.ref.get("special_profiles")
            if sp is None:
                ctx.case("M05.SPECIAL_PROFILE_INHERITED", S.inconclusive, "perfiles especiales aportados", f"{cid}: sin special_profiles en la referencia", P, ev, reason="sin baseline", key=cid)
                return
            prof = o.get("profile")
            if prof not in sp:
                ctx.case("M05.SPECIAL_PROFILE_INHERITED", S.review_required, "perfil declarado por el operador", f"{cid}: perfil {prof} no figura en la referencia", P, ev, key=cid)
                return
            missing = absent(o, "profile_missing", "effective_profile")
            if missing:
                ctx.case("M05.SPECIAL_PROFILE_INHERITED", S.inconclusive, "perfil ausente no hereda el privado",
                         f"{cid}: faltan {missing}; sin observar el perfil efectivo no se concluye", P, ev, reason="sin observación", key=cid)
                return
            inherited = bool(o.get("profile_missing")) and o.get("effective_profile") == "private"
            ctx.case("M05.SPECIAL_PROFILE_INHERITED", S.failed if inherited else S.passed, "perfil ausente no hereda el privado", f"{cid}: " + ("perfil especial ausente heredó el perfil privado" if inherited else "sin herencia indebida"), P, ev, key=cid)
        elif kind == "age_boundary":
            rule = ctx.ref.get("age_rule")
            if not rule or "min_age" not in rule:
                ctx.case("M05.AGE_RULE_VIOLATED", S.review_required, "regla de edad aprobada", f"{cid}: sin regla de edad aportada; no se inventan umbrales", P, ev, key=cid)
                return
            expected = int(o["age"]) >= int(rule["min_age"])
            if not expected and o.get("exception_applied"):
                if o["exception_applied"] in rule.get("exceptions", []):
                    expected = True
                else:
                    ctx.case("M05.AGE_RULE_VIOLATED", S.failed, "excepciones sólo si figuran en el perfil", f"{cid}: excepción {o['exception_applied']} no figura en la regla aportada", P, ev, key=cid)
                    return
            guardian_below = rule.get("sensitive_guardian_below")
            if expected and o.get("data_sensitive") and guardian_below is not None and int(o["age"]) < int(guardian_below):
                expected = bool(o.get("guardian_consent"))
            ctx.case("M05.AGE_RULE_VIOLATED", S.passed if bool(o.get("allowed")) == expected else S.failed, f"acceso={expected} a los {o.get('age')} años",
                     f"{cid}: edad {o.get('age')} -> acceso {o.get('allowed')} (regla aportada min_age={rule['min_age']})", P, ev, key=cid)


register(M05())
