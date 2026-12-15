"""M11: TLS, cifrado, secretos y rotación (SPEC §20)."""
from __future__ import annotations

import re

from ..config import ScopeError, resolve_in_scope
from ..contracts import CaseStatus as S, EvidenceOrigin as O
from ..runtime import remaining
from ..probes.tls import VERSION_ORDER, probe_tls, probe_tls_version, version_at_least
from ..readers.native import NATIVE_LIMIT, read_native
from ..registry import register
from .base import Ctx, RuleSpec, ValidationCheck
from .common import absent

STRONG = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]
# Variables de configuración sin comillas (`.env`, propiedades, INI, YAML): `DB_PASSWORD=valor`, `password: valor`.
KV_ENV = re.compile(r"(?im)^\s*(?:export\s+)?([A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|API[_-]?KEY|TOKEN|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_.-]*)\s*[=:]\s*([^\s'\"#][^\s#]{7,})\s*$")
CONFIG_NAMES = (".env", ".properties", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".sh")
KV = re.compile(r"""(?i)\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*(['"])([^'"\n]{6,})\2""")
# Clave entre comillas o con `=>` (JSON, arreglos PHP, hashes Ruby: `'api_key' => '...'`, `"token": "..."`). Más estricto que KV: el valor no lleva
# espacios y contiene algún dígito o símbolo, para no tomar por secreto un mensaje de interfaz como `'password' => 'Contraseña inválida.'` o `'token' => 'Sesión'`.
KV_QUOTED = re.compile(r"""(?i)\b(password|passwd|secret|api[_-]?key|token)\b['"]?\s*(?:=>|:)\s*(['"])((?=[^'"]*[\d_/+=-])[^\s'"]{8,})\2""")
# Referencia a variable de entorno (p. ej. `secret = "env(APPLE_SECRET)"` en un archivo de configuración): no contiene el secreto.
ENV_REF = re.compile(r"env\([A-Za-z_][A-Za-z0-9_]*\)")
PLACEHOLDER = re.compile(r"(?i)\$\{|<[^>]+>|changeme|example|xxx|your_|placeholder|\*{3,}|dummy|todo|process\.env|getenv|environ")


class M11(ValidationCheck):
    check_id = "M11"
    version = "1.1.0"
    method = "A+S"
    inputs = ("reference.M11.endpoints + tls_baseline", "repositorio (secretos)", "evidence: crypto-cases.json (evidence-cases/1)")
    rules = (
        RuleSpec("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", "Todo almacén con datos clasificados declara cifrado o seudonimización en reposo con evidencia.", ("crypto-cases.json",), optional=True,
                 extension="art. 14 quinquies a): seudonimización y cifrado de datos personales como medida de seguridad",
                 human_review="Si la medida es adecuada al riesgo la decide una persona; una declaración no prueba el cifrado efectivo."),
        RuleSpec("M11.TLS_BASELINE_FAILED", "La versión TLS negociada cumple la baseline.", ("reference.M11.tls_baseline", "endpoints o tls_report"), probe_id="tls-handshake",
                 recommendation="Subir la versión mínima de TLS del servidor."),
        RuleSpec("M11.CERTIFICATE_INVALID", "El certificado y el nombre se validan correctamente.", ("endpoints o tls_report",), probe_id="tls-handshake",
                 recommendation="Instalar un certificado válido para el nombre servido."),
        RuleSpec("M11.EMBEDDED_SECRET", "No hay secretos embebidos en el repositorio.", ("repositorio",), human_review="Un candidato ambiguo requiere revisión.",
                 recommendation="Mover el secreto a un gestor de secretos y rotarlo."),
        RuleSpec("M11.DECRYPTION_PERMISSION_EXCESSIVE", "Una identidad sin permiso no descifra.", ("crypto-cases.json",), probe_id="crypto-probe"),
        RuleSpec("M11.KEY_ROTATION_FAILED", "La rotación conserva el acceso a datos nuevos y anteriores.", ("crypto-cases.json",), probe_id="crypto-probe"),
        RuleSpec("M11.CIPHERTEXT_TAMPER_ACCEPTED", "Un texto cifrado alterado se rechaza.", ("crypto-cases.json",), probe_id="crypto-probe"),
        RuleSpec("M11.CLEARTEXT_OR_INSECURE_CLIENT", "El cliente no admite tráfico en claro ni desactiva protecciones.", ("manifiestos nativos",), optional=True),
        RuleSpec("M11.REVOKED_CREDENTIAL_VALID", "Una credencial revocada deja de ser válida.", ("crypto-cases.json",), optional=True),
        RuleSpec("M11.ENVIRONMENT_CREDENTIALS_SHARED", "Los entornos usan credenciales distintas y los de prueba no comparten las de producción.", ("crypto-cases.json",), optional=True, human_review="El uso excepcional de datos reales se revisa."),
    )

    def inspect(self, ctx: Ctx) -> None:
        self._extra(ctx)
        self._at_rest(ctx)
        self._secrets(ctx)
        self._native(ctx)
        self._reports(ctx)
        cases, problem = ctx.envelope("crypto-cases.json")
        if problem:
            ctx.case("M11.KEY_ROTATION_FAILED", S.inconclusive, "evidencia aplicable", problem, O.provided_report, reason=problem)
        P, ev = O.provided_report, [ctx.evidence_id("crypto-cases.json")]
        for c in cases or []:
            kind, cid, o = c.get("kind"), str(c.get("case_id")), c.get("observations", {})
            if kind == "key_rotation":
                ok = o.get("old_data_readable") and o.get("new_data_readable") and o.get("authorized_access_kept", True)
                ctx.case("M11.KEY_ROTATION_FAILED", S.passed if ok else S.failed, "datos anteriores y nuevos legibles tras rotar", f"{cid}: " + ("rotación correcta" if ok else "pérdida de acceso tras rotar"), P, ev, key=cid)
            elif kind == "decrypt_permission":
                denied = o.get("unauthorized_decrypt_denied")
                ctx.case("M11.DECRYPTION_PERMISSION_EXCESSIVE", S.passed if denied else S.failed, "descifrado ajeno denegado", f"{cid}: " + ("denegado" if denied else "identidad sin permiso pudo descifrar"), P, ev, key=cid)
            elif kind == "tamper":
                if absent(o, "authenticated_encryption", "profile_authorizes_tamper"):
                    ctx.case("M11.CIPHERTEXT_TAMPER_ACCEPTED", S.inconclusive, "esquema autenticado y prueba autorizada por el perfil",
                             f"{cid}: faltan `authenticated_encryption` o `profile_authorizes_tamper`; la alteración solo se prueba con perfil autorizante y esquema de integridad autenticada", P, ev, reason="sin observación", key=cid)
                    continue
                if o["profile_authorizes_tamper"] is not True:
                    ctx.case("M11.CIPHERTEXT_TAMPER_ACCEPTED", S.inconclusive, "prueba autorizada por el perfil", f"{cid}: el perfil no autoriza la alteración de ciphertext; la prueba no aplica", P, ev, reason="sin referencia", key=cid)
                    continue
                if o["authenticated_encryption"] is not True:
                    ctx.case("M11.CIPHERTEXT_TAMPER_ACCEPTED", S.review_required, "esquema con integridad autenticada", f"{cid}: el esquema ({o.get('scheme', 'no informado')}) no exige integridad autenticada; la regla no aplica y el esquema se revisa", P, ev, key=cid)
                    continue
                rejected = o.get("tampered_rejected")
                ctx.case("M11.CIPHERTEXT_TAMPER_ACCEPTED", S.passed if rejected else S.failed, "ciphertext alterado rechazado", f"{cid}: " + ("rechazado" if rejected else "se aceptó un ciphertext alterado"), P, ev, key=cid)
            elif kind not in {"tls_report", "credential_revocation", "env_separation"}:
                ctx.limit(f"caso {cid} con kind desconocido ignorado")

    # --- secretos -------------------------------------------------------
    def _secrets(self, ctx: Ctx) -> None:
        n_files = hits = 0
        for rel, data in ctx.repo_files():
            n_files += 1
            is_config = rel.lower().endswith(CONFIG_NAMES) or rel.rsplit("/", 1)[-1].lower().startswith(".env")
            for ln, line in enumerate(data.decode("utf-8", "ignore").splitlines(), 1):
                loc = f"{rel}:{ln}"
                strong = False
                for name, pat in STRONG:
                    m = pat.search(line)
                    # el marcador de ejemplo solo descarta si está en el propio valor: un comentario cercano no oculta un secreto real
                    if m and not PLACEHOLDER.search(m.group(0)):
                        hits += 1
                        strong = True
                        ctx.case("M11.EMBEDDED_SECRET", S.failed, "sin secretos embebidos", f"secreto tipo {name} en {loc} (valor redactado)", evidence_ids=[loc])
                if strong:
                    continue
                m = KV.search(line) or KV_QUOTED.search(line)
                if m and not PLACEHOLDER.search(m.group(3)) and not ENV_REF.fullmatch(m.group(3)):
                    hits += 1
                    ctx.case("M11.EMBEDDED_SECRET", S.review_required, "sin secretos embebidos", f"posible secreto ({m.group(1).lower()}) en {loc} (valor redactado)", evidence_ids=[loc])
                elif is_config and (e := KV_ENV.match(line)) and not PLACEHOLDER.search(e.group(2)) and not ENV_REF.fullmatch(e.group(2)):
                    hits += 1
                    ctx.case("M11.EMBEDDED_SECRET", S.review_required, "sin secretos embebidos", f"posible secreto ({e.group(1).lower()}) en {loc} (valor redactado)", evidence_ids=[loc])
        if n_files and not hits:
            ctx.case("M11.EMBEDDED_SECRET", S.passed, "sin secretos embebidos", f"{n_files} archivos examinados con detectores declarados (clave privada, AWS, JWT, GitHub, Slack, Stripe, Google, clave=valor y variables de configuración)")
        elif not n_files:
            ctx.case("M11.EMBEDDED_SECRET", S.inconclusive, "repositorio examinado", "sin archivos examinables", reason="repositorio vacío")

    def _native(self, ctx: Ctx) -> None:
        obs = [o for o in read_native(ctx.repo_files()) if o.kind in {"cleartext", "ats", "debuggable", "insecure_flag", "update_feed"}]
        if not obs:
            return
        ctx.limit(NATIVE_LIMIT)
        for o in obs:
            insecure = (o.kind == "cleartext" and o.value == "true") or o.kind in {"ats", "insecure_flag", "update_feed"} or (o.kind == "debuggable" and o.value == "true")
            ctx.case("M11.CLEARTEXT_OR_INSECURE_CLIENT", S.failed if insecure else S.passed, "sin tráfico en claro ni protecciones desactivadas",
                     f"{o.key}={o.value} en {o.locator}", evidence_ids=[o.locator], native=o)

    # --- cifrado o seudonimización en reposo (art. 14 quinquies a) ------------
    PROTECTIONS = ("encryption", "pseudonymization")

    def _at_rest(self, ctx: Ctx) -> None:
        cases, _ = ctx.envelope("crypto-cases.json")
        P, ev = O.provided_report, [ctx.evidence_id("crypto-cases.json")]
        for c in cases or []:
            if c.get("kind") != "data_store":
                continue
            cid, o = str(c.get("case_id")), c.get("observations", {})
            if not o.get("holds_classified_data"):
                continue  # un almacén sin datos clasificados queda fuera de la regla
            prot = o.get("at_rest_protection")
            if prot == "none":
                ctx.case("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", S.failed, "cifrado o seudonimización en reposo", f"{cid}: {o.get('store_id')} con datos clasificados declara no tener protección en reposo", P, ev, key=cid)
            elif prot in self.PROTECTIONS and o.get("evidence_ref"):
                ctx.case("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", S.passed, "cifrado o seudonimización en reposo", f"{cid}: {o.get('store_id')} declara {prot} (evidencia {o['evidence_ref']}; la adecuación al riesgo es humana)", P, ev, key=cid)
            else:
                ctx.case("M11.AT_REST_ENCRYPTION_NOT_EVIDENCED", S.review_required, "cifrado o seudonimización en reposo",
                         f"{cid}: {o.get('store_id')} con datos clasificados sin protección en reposo declarada o sin evidencia ({prot or 'no declarada'})", P, ev, key=cid)

    # --- TLS aportado --------------------------------------------------
    def _reports(self, ctx: Ctx) -> None:
        base = ctx.ref.get("tls_baseline", {})
        cases, _ = ctx.envelope("crypto-cases.json")
        for c in cases or []:
            if c.get("kind") == "tls_report":
                self._tls_case(ctx, str(c.get("case_id")), c.get("observations", {}), base, O.provided_report)

    def _tls_case(self, ctx: Ctx, cid: str, o: dict, base: dict, origin: O) -> None:
        if o.get("error_kind") == "certificate" or o.get("certificate_valid") is False:
            ctx.case("M11.CERTIFICATE_INVALID", S.failed, "certificado y nombre válidos", f"{cid}: certificado rechazado ({o.get('error', 'inválido')})", origin, key=cid)
            return
        if o.get("error_kind") in ("connect", "refused", "protocol"):
            ctx.case("M11.CERTIFICATE_INVALID", S.inconclusive, "handshake completado", f"{cid}: sin handshake ({o.get('error_kind')}: {o.get('error')})", origin, reason="sin acceso al destino", key=cid)
            return
        if not (o.get("ok") is True or o.get("certificate_valid") is True):
            ctx.case("M11.CERTIFICATE_INVALID", S.inconclusive, "certificado y nombre validados", f"{cid}: el reporte no trae `certificate_valid`; sin observar la validación no se concluye", origin,
                     reason="sin observación", key=cid)
        else:
            ctx.case("M11.CERTIFICATE_INVALID", S.passed, "certificado y nombre válidos", f"{cid}: certificado válido", origin, key=cid)
        minimum = base.get("min_version")
        if not minimum:
            ctx.case("M11.TLS_BASELINE_FAILED", S.inconclusive, "baseline TLS", f"{cid}: sin min_version en la referencia", origin, reason="sin baseline", key=cid)
            return
        ok = version_at_least(o.get("version", ""), minimum)
        if ok is None:
            ctx.case("M11.TLS_BASELINE_FAILED", S.inconclusive, f">= {minimum}", f"{cid}: versión {o.get('version')!r} no comparable", origin, reason="versión desconocida", key=cid)
        else:
            ctx.case("M11.TLS_BASELINE_FAILED", S.passed if ok else S.failed, f"TLS >= {minimum}", f"{cid}: negociado {o.get('version')}", origin, key=cid)

    # --- ensayo aislado: sonda TLS real ---------------------------------
    def test(self, ctx: Ctx) -> None:
        self.run_probes(ctx)
        self.inspect(ctx)
        base = ctx.ref.get("tls_baseline", {})
        ca = None
        if ctx.ref.get("ca_bundle"):
            try:
                ca = resolve_in_scope(ctx.profile.reference_root, ctx.ref["ca_bundle"])
            except ScopeError as e:
                ctx.limit(str(e))
        eps = ctx.ref.get("endpoints", [])
        for ep in eps:
            endpoint = f"{ep['host']}:{int(ep.get('port', 443))}"
            if endpoint not in ctx.profile.tls_permissions.get(ctx.request.test_profile_id, []):
                for rid in ("M11.TLS_BASELINE_FAILED", "M11.CERTIFICATE_INVALID"):
                    ctx.case(rid, S.not_executed, "endpoint autorizado", reason="destino TLS no autorizado", key=endpoint)
                continue
            res = probe_tls(ep["host"], int(ep.get("port", 443)), timeout=remaining(min(ctx.profile.probe_timeout_s, 60)), cafile=ca)
            self._tls_case(ctx, f"probe-{ep['host']}:{ep.get('port', 443)}", res, base, O.executed_by_verifier)
            self._downgrade(ctx, ep, base, ca)
        if not eps:
            ctx.limit("Sin endpoints configurados: la sonda TLS no se ejecutó.")
        self.declare_missing_probes(ctx)

    def _downgrade(self, ctx: Ctx, ep: dict, base: dict, ca) -> None:
        """Comprueba que el servidor RECHAZA cada versión inferior a la baseline (no solo que negocie una alta)."""
        minimum = base.get("min_version")
        if minimum not in VERSION_ORDER:
            return
        host, port = ep["host"], int(ep.get("port", 443))
        below = [v for v, n in VERSION_ORDER.items() if n < VERSION_ORDER[minimum]]
        accepted, undecided, rejected = [], [], []
        for v in below:
            r = probe_tls_version(host, port, v, timeout=remaining(min(ctx.profile.probe_timeout_s, 60)), cafile=ca)
            (accepted if r["accepted"] else rejected if r.get("error_kind") == "protocol" else undecided).append(v if r["accepted"] or r.get("error_kind") == "protocol" else f"{v} ({r.get('error_kind')})")
        cid = f"downgrade-{host}:{port}"
        if accepted:
            ctx.case("M11.TLS_BASELINE_FAILED", S.failed, f"el servidor rechaza versiones < {minimum}", f"{cid}: el servidor acepta {', '.join(accepted)} (baseline {minimum})", O.executed_by_verifier, [f"probe:{host}:{port}"], key=cid)
        elif undecided:
            no_access = any("connect" in u or "refused" in u for u in undecided)
            ctx.case("M11.TLS_BASELINE_FAILED", S.inconclusive, f"el servidor rechaza versiones < {minimum}", f"{cid}: no se pudo comprobar {', '.join(undecided)}", O.executed_by_verifier, [f"probe:{host}:{port}"],
                     reason="sin acceso al destino" if no_access else "capacidad no implementada: este cliente no negocia la versión", key=cid)
        elif rejected:
            ctx.case("M11.TLS_BASELINE_FAILED", S.passed, f"el servidor rechaza versiones < {minimum}", f"{cid}: el servidor rechaza {', '.join(rejected)}", O.executed_by_verifier, [f"probe:{host}:{port}"], key=cid)

    def _extra(self, ctx: Ctx) -> None:
        cases, _ = ctx.envelope("crypto-cases.json")
        for c in cases or []:
            if c.get("kind") == "credential_revocation":
                o, cid = c.get("observations", {}), str(c.get("case_id"))
                P, ev = O.provided_report, [ctx.evidence_id("crypto-cases.json")]
                if absent(o, "revoked_still_valid"):  # una observación omitida no se lee como «rechazada»
                    ctx.case("M11.REVOKED_CREDENTIAL_VALID", S.inconclusive, "credencial revocada observada",
                             f"{cid}: el caso no trae `revoked_still_valid`; sin observarlo no se concluye", P, ev, reason="sin observación", key=cid)
                    continue
                bad = o.get("revoked_still_valid")
                ctx.case("M11.REVOKED_CREDENTIAL_VALID", S.failed if bad else S.passed, "credencial revocada rechazada",
                         f"{cid}: " + ("la credencial revocada sigue siendo válida" if bad else "rechazada"), P, ev, key=cid)
            elif c.get("kind") == "env_separation":
                o, cid = c.get("observations", {}), str(c.get("case_id"))
                P, ev = O.provided_report, [ctx.evidence_id("crypto-cases.json")]
                envs = o.get("environments", [])
                creds = [e.get("credential_ref") for e in envs]
                if not envs or any(not x for x in creds):
                    ctx.case("M11.ENVIRONMENT_CREDENTIALS_SHARED", S.inconclusive, "credencial por entorno", f"{cid}: entornos o credenciales sin declarar", P, ev, reason="sin observación", key=cid)
                else:
                    shared = len(set(creds)) != len(creds)
                    real = bool(o.get("real_data_in_test"))
                    ctx.case("M11.ENVIRONMENT_CREDENTIALS_SHARED", S.failed if shared else (S.review_required if real else S.passed), "credenciales distintas por entorno",
                             f"{cid}: " + ("credenciales compartidas entre entornos" if shared else ("datos reales en prueba: revisión humana" if real else "entornos separados")), P, ev, key=cid)


register(M11())
