"""Marco común de checks: reglas, contexto con lecturas confinadas y finalización."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

import yaml
from ..runtime import remaining

from ..config import ScopeError, TargetProfile, read_bounded, resolve_in_scope
from ..contracts import Case, CaseStatus, CheckRequest, EvidenceOrigin, Mode, infer_reason_code
from ..probes import IMPLEMENTED_PROBES

SURFACES = {"web", "api", "mobile", "desktop", "worker"}

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "build", ".gradle", ".idea"}
TEXT_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".swift", ".go", ".rb", ".php", ".cs",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".properties", ".xml", ".gradle",
    ".plist", ".cfg", ".conf", ".html", ".md", ".txt", ".sql",
    # lenguajes y formatos frecuentes que antes no se leían (secretos, URL y destinos en ellos pasaban inadvertidos)
    ".dart", ".svelte", ".vue", ".astro", ".sh", ".bash", ".zsh", ".ps1", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm",
    ".scala", ".kts", ".groovy", ".ex", ".exs", ".lua", ".pl", ".tf", ".tfvars", ".hcl", ".pem", ".key", ".crt", ".csv", ".jsonl",
    ".graphql", ".proto", ".gql", ".css", ".scss", ".razor", ".cshtml", ".erb", ".ejs", ".twig", ".blade.php", ".mod", ".csproj", ".mjs", ".cjs",
}
# Archivos sin extensión o con nombre especial que pueden contener configuración y credenciales.
TEXT_NAMES = {"dockerfile", "makefile", "jenkinsfile", "procfile", "gemfile", "podfile", ".npmrc", ".pypirc", ".netrc", ".htpasswd", ".gitconfig"}


def is_text_candidate(name: str) -> bool:
    n = name.lower()
    return n in TEXT_NAMES or n.startswith(".env") or n.startswith("dockerfile.")


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    criterion: str
    required_inputs: tuple[str, ...]
    supported_methods: tuple[str, ...] = ("static_inspection", "provided_evidence")
    human_review: str = ""
    recommendation: str = ""
    missing_reason: str = "sin entradas o evidencia para evaluar la regla"
    probe_id: Optional[str] = None  # sonda registrada para ensayo aislado
    optional: bool = False  # sólo aplica si existe material de entrada (se declara si no aplica)
    extension: str = ""  # regla derivada de la ley, fuera del SPEC v2.2 (fundamento); requiere aprobación de privacidad/Legal


class Ctx:
    """Contexto de ejecución: todo acceso a disco pasa por aquí (confinado y con digest)."""

    def __init__(
        self,
        profile: TargetProfile,
        request: CheckRequest,
        check_id: str,
        reference_all: dict,
        evidence_dir: Optional[Path],
        probe_ids: Optional[set[str]] = None,
    ):
        self.profile = profile
        self.request = request
        self.check_id = check_id
        self.global_ref = reference_all
        self.ref: dict = reference_all.get(check_id) or {}
        self.artifact_revision: Optional[str] = reference_all.get("artifact_revision")
        self.evidence_dir = evidence_dir
        self.mode = request.mode
        self.probe_ids = probe_ids or set()
        self.cases: list[Case] = []
        self.rem_keys: dict[str, str] = {}
        self.limitations: list[str] = []
        self.evidence_manifest: list[dict] = []
        self.artifacts: dict[str, bytes] = {}  # nombre de archivo -> salida cruda de una sonda; reporting la redacta al escribir
        self.digest_parts: list[tuple[str, bytes]] = []
        self._n = 0
        self.incomplete_sources: set[str] = set()
        self.unbound_inputs: set[str] = set()
        self.surface_by_key: dict[str, str] = {}
        self.live_cases: dict[str, list[dict]] = {}  # casos ejecutados por una sonda HTTP, por archivo de evidencia equivalente
        self.live_keys: dict[str, str] = {}  # case_id de un caso vivo -> sonda que lo ejecutó
        self.live_evidence: dict[str, bytes] = {}  # exportaciones leídas por una sonda (p. ej. sinks tras sembrar canarios), por ruta de evidencia
        self.probe_status: dict[str, int] = {}  # sonda -> casos declarados que se intentaron
        self._pii = None
        self._code = None

    # --- casos ---------------------------------------------------------
    def guard(self, rule_id: str, cid: str, fn, *args, origin: EvidenceOrigin = EvidenceOrigin.provided_report, evidence_ids: Optional[list[str]] = None):
        """Ejecuta la evaluación de un caso aportado; si viene mal formado queda un caso `inconclusive` y el resto del check sigue."""
        try:
            return fn(*args)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
            self.case(rule_id, CaseStatus.inconclusive, "caso con las observaciones requeridas", f"{cid}: caso mal formado ({type(e).__name__}: {e}); no se evalúa",
                      origin, evidence_ids, reason="formato inválido del caso aportado", key=cid)
            return None

    def case(
        self,
        rule_id: str,
        status: CaseStatus,
        expected: str,
        observed: str = "",
        origin: EvidenceOrigin = EvidenceOrigin.static_inspection,
        evidence_ids: Optional[list[str]] = None,
        reason: Optional[str] = None,
        key: str = "",
        scenario_id: Optional[str] = None,
        native=None,
    ) -> Case:
        remaining()
        self._n += 1
        if native:
            key = f"native:{native.os}:{native.kind}:{native.locator}:{native.key}"
            scenario_id = key
        if key in self.live_keys and origin is EvidenceOrigin.provided_report:  # el caso lo ejecutó el verificador con una sonda: no es evidencia aportada
            origin = EvidenceOrigin.executed_by_verifier
            evidence_ids = [f"probe:{self.live_keys[key]}" if e.startswith("evidence:") else e for e in (evidence_ids or [])]
        c = Case(
            case_id=f"{rule_id}#{self._n:03d}{('-' + key) if key else ''}",
            rule_id=rule_id,
            status=status,
            expected=expected,
            observed=observed,
            origin=origin,
            evidence_ids=evidence_ids or [],
            reason=reason,
            reason_code=infer_reason_code(reason),
            source_case_id=key or None,
            surface=native.platform if native else self.surface_by_key.get(key) if key else None,
        )
        if self.profile.remediation_enabled and scenario_id:
            import hashlib
            import json
            parts = ["v1", self.request.target_id, self.request.scope_id, self.check_id,
                     rule_id, c.surface, c.origin.value, scenario_id]
            self.rem_keys[c.case_id] = hashlib.sha256(json.dumps(parts).encode()).hexdigest()
        self.cases.append(c)
        return c

    def code_model(self):
        """Observaciones de código (rutas, modelos, logging, paquetes) del snapshot; se analiza una vez por digest."""
        if self._code is None:
            from ..readers.code import analyze

            cached = analyze(self.repo_files())
            self._code = cached
            for pk, n in cached.files.items():
                self.limit(f"Código analizado: {n} archivo(s) con el paquete «{pk}» ({'; '.join(cached.recognizes.get(pk, ()))[:260]}).")
            if cached.unrecognized:
                self.limit("Código sin paquete de patrones (no analizado): " + ", ".join(f"{e} ({n})" for e, n in sorted(cached.unrecognized.items())) + ".")
            self.incomplete_sources.update(cached.unparsed)
            if cached.unparsed:
                self.limit(f"Archivos de código que no se pudieron analizar: {len(cached.unparsed)} (p. ej. {cached.unparsed[0]}).")
        return self._code

    def pii_registry(self):
        """Registro de PII de `reference.PII` (criterios del operador); vacío si no se aportó."""
        if self._pii is None:
            from ..readers.pii import load_registry

            self._pii = load_registry(self.global_ref.get("PII"))
            for p in self._pii.problems:
                self.limit(f"PII: {p}")
        return self._pii

    def limit(self, text: str) -> None:
        if text not in self.limitations:
            self.limitations.append(text)

    # --- lecturas ------------------------------------------------------
    def _track(self, rel: str, data: bytes, kind: str, origin: str, scope: str) -> str:
        import hashlib

        eid = f"{scope}:{rel}"
        existing = next((e for e in self.evidence_manifest if e["evidence_id"] == eid), None)
        if existing and existing["sha256"] != hashlib.sha256(data).hexdigest():
            self.incomplete_sources.add(rel)
            self.limit("Se recibieron contenidos distintos para una misma fuente durante la ejecución")
        self.digest_parts.append((eid, data))
        if existing is None:
            self.evidence_manifest.append(
                {
                    "evidence_id": eid,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                    "type": kind,
                    "origin": origin,
                    "classification": "redacted_reference_only",
                }
            )
        return eid

    def metadata_case(self, rule_id: str, criterion: str, label: str, obj: dict, fields: dict, origin=EvidenceOrigin.provided_report,
                      evidence_ids: Optional[list[str]] = None, key: str = "", declared: tuple = ()) -> Case:
        """Comprueba que `obj` consigne los campos de `fields` ({clave: etiqueta}); `declared` lista claves donde una lista vacía cuenta como declarada.
        Faltante => review_required (metadatos incompletos, nunca fallo); nada de esto juzga la suficiencia del contenido."""
        miss = [lbl for k, lbl in fields.items() if (obj.get(k) is None or obj.get(k) == "" or (obj.get(k) == [] and k not in declared))]
        return self.case(rule_id, CaseStatus.review_required if miss else CaseStatus.passed, criterion,
                         f"{label}: " + (f"faltan {miss}" if miss else "campos exigidos presentes (la suficiencia es humana)"), origin, evidence_ids, key=key)

    def store_artifact(self, eid: str, filename: str, data: bytes, kind: str) -> None:
        """Conserva la salida de una sonda como evidencia del reporte (se escribe redactada en evidence-redacted/)."""
        import hashlib

        self.artifacts[filename] = data
        self.evidence_manifest.append(
            {"evidence_id": eid, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "type": kind,
             "origin": "executed_by_verifier", "classification": "redacted_copy_stored", "file": f"evidence-redacted/{filename}"}
        )

    def read_repo(self, rel: str) -> bytes:
        remaining()
        p = resolve_in_scope(self.profile.repository_root, rel)
        data = read_bounded(p, self.profile.max_input_bytes)
        self._track(rel, data, p.suffix or "file", "static_inspection", "repo")
        return data

    def repo_files(self, exts: Optional[set[str]] = None) -> Iterator[tuple[str, bytes]]:
        """Itera archivos de texto del repositorio sin salir del ámbito."""
        root = self.profile.repository_root.resolve()
        if not root.is_dir():
            self.limit(f"repository_root no existe: {root.name}")
            return
        skipped_size = skipped_link = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                remaining()
                p = Path(dirpath) / fn
                ext = p.suffix.lower() if p.suffix else p.name.lower()
                if exts is None and is_text_candidate(p.name):
                    ext = ".env" if p.name.lower().startswith(".env") else ".txt"
                elif (exts or TEXT_EXTS) and ext not in (exts or TEXT_EXTS):
                    continue
                try:
                    resolved = p.resolve()
                    resolved.relative_to(root)
                except (ValueError, OSError):
                    self.incomplete_sources.add(p.name)
                    skipped_link += 1
                    continue
                rel = p.relative_to(root).as_posix()
                try:
                    data = read_bounded(resolved, self.profile.max_input_bytes)
                except ScopeError:
                    self.incomplete_sources.add(rel)
                    skipped_size += 1
                    continue
                if b"\0" in data[:2048]:
                    continue
                self._track(rel, data, ext, "static_inspection", "repo")
                yield rel, data
        if skipped_size:
            self.limit(f"{skipped_size} archivo(s) omitidos por exceder el límite de tamaño")
        if skipped_link:
            self.limit(f"{skipped_link} enlace(s) fuera del ámbito no seguidos")

    def read_source(self, source: dict) -> Optional[bytes]:
        """Entradas declaradas. Nunca buscar una ruta ausente en otra raíz."""
        path = str(source.get("path", ""))
        if source.get("origin", "evidence") == "evidence":
            return self.read_evidence(path)
        if source.get("origin") != "repository":
            self.limit("Origen de datos desconocido")
            return None
        try:
            return self.read_repo(path)
        except (OSError, ScopeError, ValueError):
            self.limit("Archivo de proyecto ausente, demasiado grande o fuera del alcance")
            return None

    def read_evidence(self, rel: str) -> Optional[bytes]:
        remaining()
        if rel in self.live_evidence:  # lo obtuvo el verificador en esta corrida, no lo aportó el operador
            data = self.live_evidence[rel]
            self._track(rel, data, ".txt", "executed_by_verifier", "probe")
            return data
        if self.evidence_dir is None:
            return None
        try:
            p = resolve_in_scope(self.evidence_dir, rel)
        except ScopeError as e:
            self.limit(str(e))
            return None
        if not p.is_file():
            return None
        try:
            data = read_bounded(p, self.profile.max_evidence_bytes)
        except ScopeError as e:
            self.limit(str(e))
            return None
        self._track(rel, data, p.suffix or "file", "provided_report", "evidence")
        return data

    def evidence_json(self, rel: str) -> Any:
        data = self.read_evidence(rel)
        if data is None:
            return None
        try:
            return json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.limit(f"evidencia {rel} no es JSON válido")
            return None

    def bound_list(self, rel: str) -> tuple[Optional[list], Optional[str]]:
        """Lista aportada, opcionalmente envuelta con artifact_revision/scope_id/items.

        Envuelta: otra revisión o alcance => (None, problema), sin heredar conclusión.
        Sin envoltura (lista): se acepta, pero se declara que la revisión no está acreditada.
        """
        doc = self.evidence_json(rel)
        if doc is None:
            return None, None
        strict = self.profile.require_bound_evidence or self.profile.remediation_enabled
        if isinstance(doc, list):
            if strict:
                return None, f"{rel}: falta envoltura con artifact_revision y scope_id"
            self.unbound_inputs.add(rel)
            self.limit(f"{rel} sin artifact_revision: no se acredita que corresponda a la revisión examinada")
            return doc, None
        if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
            return None, f"{rel}: formato inválido (se espera lista o {{artifact_revision, scope_id, items}})"
        if not doc.get("scope_id"):
            self.unbound_inputs.add(rel)
        if doc.get("origin", "provided_report") != "provided_report" or doc.get("check_id", self.check_id) != self.check_id:
            return None, f"{rel}: origen o módulo incompatible"
        if strict and not doc.get("scope_id"):
            return None, f"{rel}: falta scope_id para acreditar el alcance"
        if doc.get("scope_id") not in (None, self.request.scope_id):
            return None, f"{rel}: alcance {doc.get('scope_id')!r} distinto de {self.request.scope_id!r}"
        want, got = self.artifact_revision, doc.get("artifact_revision")
        if not want:
            return None, f"{rel}: la referencia no fija artifact_revision; no se puede acreditar la versión"
        if got != want:
            return None, f"{rel}: artefacto {got!r} distinto del examinado {want!r}"
        return doc["items"], None

    def evidence_id(self, rel: str) -> str:
        return f"evidence:{rel}"

    # --- envoltorio de casos aportados --------------------------------
    def envelope(self, rel: str) -> tuple[Optional[list[dict]], Optional[str]]:
        """Casos aportados (`evidence-cases/1`) más los ejecutados en esta corrida por una sonda HTTP (origen `executed_by_verifier`)."""
        cases, problem = self._envelope_provided(rel)
        live = self.live_cases.get(rel)
        if not live:
            return cases, problem
        if problem:
            self.limit(f"{problem}; se ignora la evidencia aportada y se evalúan solo los casos ejecutados por la sonda")
        return (cases or []) + live if not problem else list(live), None

    def _envelope_provided(self, rel: str) -> tuple[Optional[list[dict]], Optional[str]]:
        """Carga `evidence-cases/1` y valida check, alcance y revisión.

        Devuelve (casos, problema). Con problema, los casos no se consideran.
        Una envoltura que se declare `executed_by_verifier` se trata como aportada:
        el verificador no ejecutó nada fuera de sus sondas.
        """
        doc = self.evidence_json(rel)
        if doc is None:
            return None, None
        if not isinstance(doc, dict) or doc.get("envelope") != "evidence-cases/1":
            return None, f"{rel}: formato de envoltura inválido"
        if doc.get("check_id") != self.check_id:
            return None, f"{rel}: pertenece a {doc.get('check_id')}, no a {self.check_id}"
        if doc.get("scope_id") != self.request.scope_id:
            return None, f"{rel}: alcance {doc.get('scope_id')!r} distinto de {self.request.scope_id!r}"
        want = self.artifact_revision
        got = doc.get("artifact_revision")
        if not want:
            return None, f"{rel}: la referencia no fija artifact_revision; no se puede acreditar la versión"
        if got != want:
            return None, f"{rel}: artefacto {got!r} distinto del examinado {want!r}"
        if doc.get("origin") not in ("provided_report", "executed_by_verifier"):
            self.unbound_inputs.add(rel)
        if doc.get("origin") == "executed_by_verifier":
            self.unbound_inputs.add(rel)
            self.limit(f"{rel} se declara executed_by_verifier; se trata como evidencia aportada")
        cases = doc.get("cases")
        if not isinstance(cases, list):
            return None, f"{rel}: 'cases' ausente"
        todo = [c for c in cases if isinstance(c, dict) and c.get("template") is True]
        if todo:
            self.limit(f"{rel}: {len(todo)} caso(s) de plantilla sin completar ignorados (`template: true`); una plantilla vacía no acredita nada.")
            cases = [c for c in cases if c not in todo]
        ids = [str(c.get("case_id")) for c in cases if isinstance(c, dict)]
        if any(not isinstance(c, dict) or not isinstance(c.get("case_id"), str) or not c["case_id"].strip() for c in cases):
            return None, f"{rel}: caso sin identificador inequívoco"
        if len(set(ids)) != len(ids) or any(k.startswith("live:") for k in ids):
            return None, f"{rel}: identificadores de caso duplicados o reservados"
        for c in cases:
            if isinstance(c, dict) and c.get("surface") in SURFACES and c.get("case_id") is not None:
                self.surface_by_key[str(c["case_id"])] = c["surface"]
        return cases, None


class ValidationCheck:
    check_id: str = ""
    version: str = "1.0.0"
    method: str = "A+S"
    platforms: tuple[str, ...] = ("web", "api", "mobile", "desktop")
    rules: tuple[RuleSpec, ...] = ()
    inputs: tuple[str, ...] = ()

    # contrato §23 ------------------------------------------------------
    def required_inputs(self, scope: Optional[str] = None) -> list[str]:
        return list(self.inputs)

    def capabilities(self, profile: TargetProfile) -> dict:
        return {
            "check_id": self.check_id,
            "method": self.method,
            "platforms": [p for p in self.platforms if p in profile.platforms],
            "rules": [
                {
                    "rule_id": r.rule_id,
                    "inspect": True,
                    "isolated_test": bool(r.probe_id and r.probe_id in IMPLEMENTED_PROBES),
                    "probe_id": r.probe_id,
                    "required_inputs": list(r.required_inputs),
                    "human_review": r.human_review,
                }
                for r in self.rules
            ],
        }

    def inspect(self, ctx: Ctx) -> None:  # pragma: no cover - abstracto
        raise NotImplementedError

    def run_probes(self, ctx: Ctx) -> None:
        """Ensayo aislado: ejecuta las sondas HTTP registradas para este check con los casos que declara el operador."""
        from ..probes.registry import HTTP_PROBES

        for pid in sorted({r.probe_id for r in self.rules if r.probe_id}):
            probe = HTTP_PROBES.get(pid)
            if probe is None or probe.check_id != self.check_id:
                continue
            if probe.runner == "restore":
                from ..probes.restore import run_restore as run
            elif probe.runner == "seed":
                from ..probes.http_cases import run_seed_canaries as run
            else:
                from ..probes.http_cases import run_probe_cases as run
            ctx.probe_status[pid] = run(ctx, probe)

    def declare_missing_probes(self, ctx: Ctx) -> None:
        """Lo que no se pudo ejecutar se declara: sonda sin registrar o registrada pero sin casos declarados/objetivo autorizado."""
        from ..probes.registry import HTTP_PROBES

        for r in self.rules:
            if not r.probe_id:
                continue
            if r.probe_id in HTTP_PROBES:
                if not ctx.probe_status.get(r.probe_id):
                    ctx.case(r.rule_id, CaseStatus.not_executed, r.criterion,
                             reason=f"sonda {r.probe_id} registrada pero sin casos declarados en reference.{self.check_id}.probe_cases o sin objetivo de ensayo autorizado (sin objetivo)", key="probe")
            elif r.probe_id not in ctx.probe_ids and r.probe_id not in IMPLEMENTED_PROBES:
                ctx.case(r.rule_id, CaseStatus.not_executed, r.criterion, reason=f"sonda {r.probe_id} no registrada para este objetivo", key="probe")

    def test(self, ctx: Ctx) -> None:
        """Ensayo aislado: sondas HTTP registradas con los casos del operador; lo no ejecutado se declara."""
        self.run_probes(ctx)
        self.inspect(ctx)
        self.declare_missing_probes(ctx)

    def finalize(self, ctx: Ctx) -> None:
        """Cada regla en alcance debe tener al menos un caso; si no, queda no ejecutada."""
        scope = set(ctx.ref.get("rules_in_scope") or [r.rule_id for r in self.rules])
        have = {c.rule_id for c in ctx.cases}
        for r in self.rules:
            if r.extension and r.rule_id in have:
                ctx.limit(f"{r.rule_id}: regla de extensión propuesta fuera del SPEC v2.2 ({r.extension}); requiere aprobación de privacidad/Legal.")
            if r.rule_id in scope and r.rule_id not in have and r.optional:
                ctx.limit(f"{r.rule_id}: sin material aplicable en las entradas; no evaluada (condicional).")
            elif r.rule_id in scope and r.rule_id not in have:
                ctx.case(r.rule_id, CaseStatus.not_executed, r.criterion, reason=r.missing_reason, key="missing")
        # Las reglas fuera de alcance declarado se quitan de los contadores
        ctx.cases[:] = [c for c in ctx.cases if c.rule_id in scope]

    def rule(self, rule_id: str) -> RuleSpec:
        for r in self.rules:
            if r.rule_id == rule_id:
                return r
        raise KeyError(rule_id)


def load_reference_file(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        return yaml.safe_load(text) or {}
    return json.loads(text)
