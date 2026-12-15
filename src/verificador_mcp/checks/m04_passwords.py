"""M04: almacenamiento de contraseñas (SPEC §13)."""
from __future__ import annotations

import re
from typing import Optional

from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..readers.records import SCHEMA_ONLY, FormatError, flatten, records
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck

# Lenguajes con patrones de hash rápido / KDF (y configuración de frameworks). Lo demás con contraseñas se declara no analizado.
CODE_EXTS = {".py", ".js", ".ts", ".java", ".kt", ".php", ".go", ".rb", ".cs", ".swift", ".rs", ".dart", ".sql", ".scala", ".groovy", ".mjs", ".cjs", ".tsx", ".jsx", ".kts"}
# Código sin patrones de contraseña: si maneja contraseñas el módulo no puede acreditar nada sobre él.
UNANALYZED_EXTS = {".ex", ".exs", ".lua", ".pl", ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm", ".vb", ".ps1", ".sh", ".bash", ".zsh", ".erb", ".ejs", ".razor", ".cshtml"}
PW_WORD = re.compile(r"(?i)password|passwd|\bpwd\b|contrase")
FAST_HEX = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{128}$")
FAST_CODE = re.compile(
    r"(?i)(hashlib\.(md5|sha1|sha224|sha256|sha384|sha512)|hashlib\.new\(\s*[\"'](md5|sha\d*)"
    r"|MessageDigest\.getInstance\(\s*[\"'](MD5|SHA-?\d*)|crypto\.createHash\(\s*[\"'](md5|sha\d*)"
    r"|md5\(|sha1\(|\bhash\(\s*[\"'](md5|sha1|sha256|sha512)[\"']"
    r"|\b(md5|sha1|sha256|sha512)\.(Sum\d*|New)\("  # Go
    r"|Digest::(MD5|SHA1|SHA256|SHA512)"  # Ruby
    r"|\b(MD5|SHA1|SHA256|SHA512)(CryptoServiceProvider|Managed)?\.Create\("  # C#
    r"|\b(Md5|Sha1|Sha256|Sha512)::(new|digest)|\bmd5::compute"  # Rust
    r"|Insecure\.(MD5|SHA1)|\bSHA256\.hash\(|CC_(MD5|SHA1|SHA256)\()"  # Swift
)
# Configuración de frameworks que fija un hasher rápido o sin sal (Django: PASSWORD_HASHERS; werkzeug: method=...).
FAST_CONFIG = re.compile(r"(?i)\b(Unsalted)?(MD5|SHA1)PasswordHasher\b|\bCryptPasswordHasher\b|generate_password_hash\([^)]*method\s*=\s*[\"'](md5|sha1|sha256|sha512|plain)[\"']")
REVERSIBLE_CODE = re.compile(r"(?i)(fernet|aes|des|cipher|encrypt)\w*[.(].*password|password.*(fernet|aes|cipher|\bencrypt)")
PLAINTEXT_CAND = re.compile(r"(?i)\bpassword\w*\s*[:=]\s*(request|req|body|data|form|input|params)\b")
# Nombre de campo de credencial en exportaciones (heurística de localización; el veredicto sale de la baseline).
CRED_FIELD = re.compile(r"(?i)(?:pass(?:word|wd)?|pwd|credential|secret|contrasena|contraseña|clave)(?:[_-]?(?:hash|digest))?$")
MD5CRYPT = re.compile(r"^\$1\$")
SHACRYPT = re.compile(r"^\$[56]\$")
EXAMPLES_PER_CASE = 3
KDF_PARAMS = {
    "argon2": [("time_cost", re.compile(r"time_cost\s*=\s*(\d+)"), "t_min"), ("memory_cost", re.compile(r"memory_cost\s*=\s*(\d+)"), "m_min"), ("parallelism", re.compile(r"parallelism\s*=\s*(\d+)"), "p_min")],
    "bcrypt": [("rounds", re.compile(r"(?:gensalt\(\s*(?:rounds\s*=\s*)?|rounds\s*=\s*|bcrypt\.hash\([^,]+,\s*)(\d+)"), "cost_min")],
    "scrypt": [("N", re.compile(r"\bscrypt\b[^\n]*?\b[nN]\s*=\s*(\d+)"), "N_min")],
}
KDF_LIBS = {"argon2": re.compile(r"argon2", re.I), "bcrypt": re.compile(r"bcrypt", re.I), "scrypt": re.compile(r"scrypt", re.I)}


def _call_span(text: str, open_idx: int) -> str:
    """Texto entre los paréntesis de la llamada que abre en `open_idx` (acotado)."""
    depth = 0
    for j in range(open_idx, min(len(text), open_idx + 800)):
        if text[j] in "([{":
            depth += 1
        elif text[j] in ")]}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:j]
    return text[open_idx + 1:open_idx + 800]


def _split_args(span: str) -> list[str]:
    parts, depth, cur = [], 0, ""
    for c in span:
        depth += 1 if c in "([{" else -1 if c in ")]}" else 0
        if c == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += c
    if cur.strip():
        parts.append(cur.strip())
    return parts


def _kwargs(parts: list[str]) -> dict[str, str]:
    out = {}
    for p in parts:
        m = re.match(r"(\w+)\s*=\s*(.+)$", p)
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out


def _int(v: Optional[str]) -> Optional[int]:
    return int(v) if v and re.fullmatch(r"\d+", v.strip()) else None


def _statement(lines: list[str], i: int, limit: int = 6) -> str:
    """La sentencia que empieza en la línea i, unida hasta cerrar los paréntesis (acotada)."""
    span = lines[i]
    depth, j = span.count("(") - span.count(")"), i
    while depth > 0 and j + 1 < len(lines) and j - i < limit:
        j += 1
        span += " " + lines[j].strip()
        depth += lines[j].count("(") - lines[j].count(")")
    return span


def parse_stored(stored: str) -> tuple[str, dict, str]:
    """Devuelve (algoritmo, parámetros, sal) o ('unknown', {}, '')."""
    m = re.match(r"^\$argon2(id|i|d)\$v=\d+\$m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$", stored)
    if m:
        return "argon2", {"m_min": int(m[2]), "t_min": int(m[3]), "p_min": int(m[4])}, m[5]
    m = re.match(r"^\$2[abxy]?\$(\d{2})\$(.{22})", stored)
    if m:
        return "bcrypt", {"cost_min": int(m[1])}, m[2]
    m = re.match(r"^pbkdf2_sha256\$(\d+)\$([^$]+)\$", stored) or re.match(r"^\$pbkdf2-sha256\$(\d+)\$([^$]+)\$", stored)
    if m:
        return "pbkdf2-sha256", {"iterations_min": int(m[1])}, m[2]
    m = re.match(r"^scrypt:(\d+):(\d+):(\d+)\$([^$]+)\$", stored)
    if m:
        return "scrypt", {"N_min": int(m[1])}, m[4]
    m = re.match(r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([^$]+)\$", stored)
    if m:
        return "scrypt", {"N_min": 2 ** int(m[1])}, m[4]
    return "unknown", {}, ""


class M04(ValidationCheck):
    check_id = "M04"
    method = "A+S"
    inputs = ("reference.M04.baseline", "reference.M04.exports", "código de autenticación", "evidence: credentials.json (sintéticas)")
    rules = (
        RuleSpec("M04.PLAINTEXT_PASSWORD", "No se almacenan contraseñas en claro.", ("credentials.json", "código"), recommendation="Almacenar con una KDF adecuada."),
        RuleSpec("M04.REVERSIBLE_PASSWORD", "No se usa cifrado reversible para contraseñas.", ("credentials.json", "código"), recommendation="Sustituir cifrado reversible por KDF."),
        RuleSpec("M04.FAST_HASH", "No se usa hash rápido genérico para contraseñas.", ("credentials.json", "código"), recommendation="Usar KDF con coste configurable."),
        RuleSpec("M04.PARAMETERS_BELOW_BASELINE", "Parámetros de la KDF cumplen la baseline aportada.", ("reference.M04.baseline", "credentials.json", "código"),
                 human_review="La baseline y la cobertura de rutas se revisan por persona.", missing_reason="sin baseline o sin KDF reconocida"),
        RuleSpec("M04.UNKNOWN_CREDENTIAL_FORMAT", "Todo formato almacenado es reconocido.", ("credentials.json",)),
        RuleSpec("M04.SALT_REUSE", "Misma contraseña sintética produce sal/hash distintos.", ("credentials.json",), optional=True),
    )

    def inspect(self, ctx: Ctx) -> None:
        baseline = ctx.ref.get("baseline", {})
        ctx.limit("Sólo se cubren las rutas de código y formatos de credencial examinados; no es cobertura total de autenticación.")
        if ctx.ref.get("delegated_idp"):
            ctx.limit(f"Autenticación delegada a IdP {ctx.ref['delegated_idp']!r}: no se examinó el almacenamiento del IdP; falta su evidencia.")
        n_code = self._code(ctx, baseline)
        n_creds = self._credentials(ctx, baseline) + self._exports(ctx, baseline)
        self._vacuous(ctx, n_code, n_creds)
        if ctx.request.mode.value == "isolated_test":
            ctx.limit("Autenticación de dos usuarios sintéticos no ejecutada. Las sales no demuestran acceso.")
            ctx.case("M04.SALT_REUSE", S.not_executed, "autenticación de ambos usuarios",
                     reason="Autenticación no ejecutada", key="authentication")
        if ctx.ref.get("migration_required") or any("legacy" in data.decode("utf8", "ignore").lower()
                and FAST_CODE.search(data.decode("utf8", "ignore")) for _, data in ctx.repo_files(CODE_EXTS)):
            ctx.limit("Migración de credenciales heredadas requiere evidencia en migration.json. No anula hallazgos.")
            rows, problem = ctx.bound_list("migration.json")
            row = rows[0] if rows and len(rows) == 1 and isinstance(rows[0], dict) else {}
            before, left = row.get("before"), row.get("remaining")
            valid = type(before) is int and type(left) is int and before > 0 and 0 <= left <= before
            state = S.inconclusive if not valid or problem else S.review_required
            ctx.case("M04.FAST_HASH", state, "avance de migración acreditado y revisado",
                     f"pendientes {left} de {before}" if valid else "sin conteo válido de migración",
                     O.provided_report, ["evidence:migration.json"] if rows else [], key="migration")

    def _code(self, ctx: Ctx, baseline: dict) -> int:
        n = 0
        unanalyzed: dict[str, list[str]] = {}
        for rel, data in ctx.repo_files(CODE_EXTS | UNANALYZED_EXTS):
            ext = "." + rel.rsplit(".", 1)[-1].lower() if "." in rel.rsplit("/", 1)[-1] else ""
            text = data.decode("utf-8", "ignore")
            if not PW_WORD.search(text):
                continue
            if ext in UNANALYZED_EXTS:
                unanalyzed.setdefault(ext, []).append(rel)
                continue
            n += 1
            lines = text.splitlines()
            for ln, line in enumerate(lines, 1):
                loc = f"{rel}:{ln}"
                if FAST_CONFIG.search(line):
                    ctx.case("M04.FAST_HASH", S.failed, "KDF para contraseñas", f"hasher rápido o sin sal fijado por configuración en {loc}", evidence_ids=[loc])
                elif FAST_CODE.search(line) and PW_WORD.search(_statement(lines, ln - 1)):
                    ctx.case("M04.FAST_HASH", S.failed, "KDF para contraseñas", f"hash rápido aplicado a contraseña en {loc}", evidence_ids=[loc])
                if REVERSIBLE_CODE.search(line):
                    ctx.case("M04.REVERSIBLE_PASSWORD", S.failed, "sin cifrado reversible", f"cifrado reversible sobre contraseña en {loc}", evidence_ids=[loc])
                if PLAINTEXT_CAND.search(line):
                    ctx.case("M04.PLAINTEXT_PASSWORD", S.review_required, "contraseña derivada con KDF antes de almacenar",
                             f"asignación directa de entrada a campo de contraseña en {loc}; confirmar que no se persiste en claro", evidence_ids=[loc])
            for alg, lib in KDF_LIBS.items():
                if not lib.search(text):
                    continue
                for name, pat, bkey in KDF_PARAMS[alg]:
                    for m in pat.finditer(text):
                        ln = text[: m.start()].count("\n") + 1
                        self._compare(ctx, alg, bkey, int(m.group(1)), baseline, f"{rel}:{ln}")
            self._pbkdf2(ctx, text, rel, baseline)
        if unanalyzed:
            ctx.limit("Código con contraseñas en lenguajes sin patrones de M04 (no analizado): " + ", ".join(f"{e} ({len(v)})" for e, v in sorted(unanalyzed.items())) + ".")
            first = sorted(unanalyzed)[0]
            ctx.case("M04.UNKNOWN_CREDENTIAL_FORMAT", S.inconclusive, "código con contraseñas analizado",
                     f"{sum(len(v) for v in unanalyzed.values())} archivo(s) con manejo de contraseñas en lenguajes sin patrones ({', '.join(sorted(unanalyzed))}): no se acredita su almacenamiento",
                     evidence_ids=[unanalyzed[first][0]], reason="capacidad no implementada: lenguaje sin patrones de contraseñas")
            n += 1
        return n

    def _pbkdf2(self, ctx: Ctx, text: str, rel: str, baseline: dict) -> None:
        """PBKDF2 en hashlib, passlib, werkzeug y Django: iteraciones contra la baseline `pbkdf2-<hash>`."""
        def at(pos: int) -> str:
            return f"{rel}:{text[:pos].count(chr(10)) + 1}"

        for m in re.finditer(r"pbkdf2_hmac\(", text):
            args = _split_args(_call_span(text, m.end() - 1))
            hname = re.sub(r"[^a-z0-9]", "", args[0].lower()) if args else ""
            kw = _kwargs(args)
            iters = _int(kw.get("iterations")) or (_int(args[3]) if len(args) > 3 and "=" not in args[3] else None)
            if hname and iters is not None:
                self._compare(ctx, f"pbkdf2-{hname}", "iterations_min", iters, baseline, at(m.start()))
        for m in re.finditer(r"\b(pbkdf2_sha256|pbkdf2_sha512)\.using\(", text):
            iters = _int(_kwargs(_split_args(_call_span(text, m.end() - 1))).get("rounds"))
            if iters is not None:
                self._compare(ctx, "pbkdf2-" + m.group(1).split("_")[1], "iterations_min", iters, baseline, at(m.start()))
        for m in re.finditer(r"method\s*=\s*[\"']pbkdf2:(sha\d+):(\d+)[\"']", text):
            self._compare(ctx, f"pbkdf2-{m.group(1)}", "iterations_min", int(m.group(2)), baseline, at(m.start()))
        if "PBKDF2PasswordHasher" in text:
            for m in re.finditer(r"\biterations\s*=\s*(\d+)", text):
                self._compare(ctx, "pbkdf2-sha256", "iterations_min", int(m.group(1)), baseline, at(m.start()))

    def _verdict(self, alg: str, bkey: str, value: int, baseline: dict) -> tuple[S, str, str]:
        mins = baseline.get(alg)
        if not mins or bkey not in mins:
            return S.inconclusive, f"baseline para {alg}.{bkey}", f"{alg} {bkey}={value} sin baseline aportada"
        if value < mins[bkey]:
            return S.failed, f"{alg}.{bkey} >= {mins[bkey]}", f"{alg} {bkey}={value} < {mins[bkey]}"
        return S.passed, f"{alg}.{bkey} >= {mins[bkey]}", f"{alg} {bkey}={value} cumple"

    def _compare(self, ctx: Ctx, alg: str, bkey: str, value: int, baseline: dict, loc: str) -> None:
        status, expected, label = self._verdict(alg, bkey, value, baseline)
        reason = "sin baseline" if status is S.inconclusive else None
        ctx.case("M04.PARAMETERS_BELOW_BASELINE", status, expected, f"{label} en {loc}", reason=reason, evidence_ids=[loc])

    def _credentials(self, ctx: Ctx, baseline: dict) -> int:
        creds, problem = ctx.bound_list("credentials.json")
        if problem:
            ctx.case("M04.UNKNOWN_CREDENTIAL_FORMAT", S.inconclusive, "credenciales de la revisión examinada", problem, O.provided_report, reason=problem)
            return 1
        if creds is None:
            return 0
        synth = ctx.ref.get("synthetic_passwords", {})
        groups: dict[str, list[tuple[str, str]]] = {}
        ev = [ctx.evidence_id("credentials.json")]
        for c in creds:
            scenario = c.get("scenario_id")
            if not isinstance(scenario, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", scenario):
                scenario = None
            user, stored = c.get("user", "?"), str(c.get("stored", ""))
            if user in synth and stored == synth[user]:
                ctx.case("M04.PLAINTEXT_PASSWORD", S.failed, "sin contraseña en claro", f"{user}: almacenada en claro", O.provided_report, ev)
                continue
            alg, params, salt = parse_stored(stored)
            if c.get("group"):
                groups.setdefault(c["group"], []).append((user, stored))
            if alg != "unknown":
                for bkey, val in params.items():
                    self._compare(ctx, alg, bkey, val, baseline, f"credentials.json:{user}")
                ctx.cases[-1].origin = O.provided_report
                if ctx.profile.remediation_enabled and scenario and params:
                    # Caso positivo por escenario, nunca inferido por ausencia de hallazgos.
                    approved = all(self._verdict(alg, k, v, baseline)[0] == S.passed for k, v in params.items())
                    ctx.case("M04.FAST_HASH", S.passed if approved else S.inconclusive,
                             "KDF reconocida y parámetros acreditados", "formato evaluado en credencial sintética",
                             O.provided_report, ev, reason=None if approved else "parámetros no acreditados",
                             scenario_id=scenario)
                continue
            rule, status, label = self._stored_verdicts(stored, baseline)[0]
            if rule == "M04.PLAINTEXT_PASSWORD":  # un valor legible que no es una contraseña sintética conocida no se afirma en claro
                ctx.case("M04.UNKNOWN_CREDENTIAL_FORMAT", S.review_required, "formato reconocido", f"{user}: formato no reconocido", O.provided_report, ev)
            else:
                ctx.case(rule, status, "KDF aprobada por la baseline", f"{user}: {label}", O.provided_report, ev,
                         reason="se requiere revisión o baseline" if status is S.inconclusive else None,
                         scenario_id=scenario if rule == "M04.FAST_HASH" else None)
        for g, items in groups.items():
            users = [u for u, _ in items]
            salts = [parse_stored(value)[2] for _, value in items]
            if len(items) < 2 or any(not isinstance(u, str) or not u.strip() or u == "?" for u in users) or len(set(users)) != len(users):
                state, detail = S.inconclusive, "faltan usuarios sintéticos distintos"
            elif not all(salts):
                state, detail = S.inconclusive, "alguna sal no es reconocible"
            elif len(set(salts)) != len(salts):
                state, detail = S.failed, "sal reutilizada"
            else:
                state, detail = S.passed, "sales distintas"
            ctx.case("M04.SALT_REUSE", state, "sales distintas para la misma contraseña sintética",
                     f"grupo {g}: {detail}", O.provided_report, ev)
        return len(creds)

    def _exports(self, ctx: Ctx, baseline: dict) -> int:
        """Exportaciones declaradas (CSV/JSON/JSONL/SQL): clasifica los valores de campos de credencial.

        Un caso por (exportación, campo, veredicto), con conteo y primeros localizadores; sin valores.
        """
        n = 0
        for e in ctx.ref.get("exports", []):
            n += 1
            eid, path = str(e.get("export_id", "?")), str(e.get("path", ""))
            ev = [ctx.evidence_id(path)]
            data = ctx.read_evidence(path)
            if data is None:
                ctx.case("M04.UNKNOWN_CREDENTIAL_FORMAT", S.inconclusive, "exportación disponible", f"{eid}: sin archivo {path}",
                         O.provided_report, ev, reason="exportación ausente", key=eid)
                continue
            explicit = {str(f) for f in e.get("fields") or []}

            def is_cand(name: str) -> bool:
                return name in explicit if explicit else bool(CRED_FIELD.search(name.replace("[]", "")))

            try:
                recs = list(records(path, data, schema_candidate=is_cand))
            except FormatError as err:
                ctx.case("M04.UNKNOWN_CREDENTIAL_FORMAT", S.inconclusive, "exportación legible", f"{eid}: {err}",
                         O.provided_report, ev, reason=str(err), key=eid)
                continue
            groups: dict[tuple, list[str]] = {}
            seen_fields: set[str] = set()
            for rec in recs:
                for fname, val in flatten(rec.fields):
                    if not is_cand(fname):
                        continue
                    seen_fields.add(fname)
                    loc = f"{rec.locator}:{fname}"
                    if val is SCHEMA_ONLY:
                        groups.setdefault(("M04.UNKNOWN_CREDENTIAL_FORMAT", S.inconclusive, "columna en esquema sin datos", fname), []).append(loc)
                        continue
                    if val is None or val == "":
                        continue
                    for key in self._stored_verdicts(str(val), baseline):
                        groups.setdefault((*key, fname), []).append(loc)
            if not seen_fields:
                ctx.case("M04.UNKNOWN_CREDENTIAL_FORMAT", S.inconclusive, "campos de credencial identificados",
                         f"{eid}: ningún campo de credencial reconocido", O.provided_report, ev, reason="sin campos de credencial", key=eid)
            for (rule, status, label, fname), locs in sorted(groups.items(), key=lambda kv: (kv[0][0], str(kv[0][1]), kv[0][3], kv[0][2])):
                ctx.case(rule, status, "KDF aprobada por la baseline y sin valores legibles",
                         f"{eid}.{fname}: {len(locs)} valor(es) con {label}; ej.: {', '.join(locs[:EXAMPLES_PER_CASE])}",
                         O.provided_report, ev + locs[:EXAMPLES_PER_CASE], reason="se requiere revisión o baseline" if status is S.inconclusive else None, key=eid)
        if n:
            ctx.limit("Exportaciones: sólo CSV/JSON/JSONL/SQL de texto; el veredicto de parámetros usa la baseline del operador, "
                      "un valor legible en un campo de credencial es un candidato (puede ser un marcador) y no se verifica unicidad de sal.")
        return n

    def _stored_verdicts(self, stored: str, baseline: dict) -> list[tuple]:
        """(regla, estado, etiqueta) por valor almacenado, sin conservar el valor."""
        alg, params, _ = parse_stored(stored)
        if alg != "unknown":
            out = []
            for bkey, val in params.items():
                status, _expected, label = self._verdict(alg, bkey, val, baseline)
                out.append(("M04.PARAMETERS_BELOW_BASELINE", status, label))
            return out
        if FAST_HEX.match(stored):
            return [("M04.FAST_HASH", S.failed, f"resumen hexadecimal de {len(stored) * 4} bits sin KDF")]
        if MD5CRYPT.match(stored):
            return [("M04.FAST_HASH", S.failed, "md5crypt ($1$)")]
        if SHACRYPT.match(stored):
            return [("M04.PARAMETERS_BELOW_BASELINE", S.inconclusive, "sha-crypt ($5$/$6$) sin baseline definida para ese algoritmo")]
        if re.match(r"^(enc|aes|fernet|rsa):", stored) or stored.startswith("gAAAA"):
            return [("M04.REVERSIBLE_PASSWORD", S.failed, "formato de cifrado reversible")]
        if len(stored) < 128 and not stored.startswith("$") and not re.search(r"[\s\x00]", stored):
            return [("M04.PLAINTEXT_PASSWORD", S.review_required, "valor legible en campo de credencial (posible texto plano)")]
        return [("M04.UNKNOWN_CREDENTIAL_FORMAT", S.review_required, "formato no reconocido")]

    def _vacuous(self, ctx: Ctx, n_code: int, n_creds: int) -> None:
        """Una regla sin ocurrencias sólo pasa si hubo material relevante examinado."""
        if not (n_code or n_creds):
            ctx.limit("No se halló código ni credenciales relacionados con contraseñas: nada que acreditar.")
            return
        have = {c.rule_id for c in ctx.cases}
        for rid in ("M04.PLAINTEXT_PASSWORD", "M04.REVERSIBLE_PASSWORD", "M04.FAST_HASH", "M04.UNKNOWN_CREDENTIAL_FORMAT"):
            if rid not in have:
                ctx.case(rid, S.passed, "sin hallazgos en lo examinado", "no se detectó el patrón en las rutas/formatos examinados", O.static_inspection)


register(M04())
