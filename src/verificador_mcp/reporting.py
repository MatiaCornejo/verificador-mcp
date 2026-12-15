"""Escritura de reportes por ejecución (SPEC §24). Los paths los genera el servidor."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import uuid
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .contracts import Case, CheckResult
from .redaction import find_kinds, redact, sanitize


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_report_id() -> str:
    return str(uuid.uuid4())


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest_inputs(parts: Iterable[tuple[str, bytes]]) -> str:
    """Digest estable sobre (nombre, contenido) ordenados por nombre."""
    h = hashlib.sha256()
    for name, data in sorted(parts, key=lambda p: p[0]):
        h.update(name.encode("utf-8") + b"\0" + hashlib.sha256(data).digest())
    return "sha256:" + h.hexdigest()


def _dump(path: Path, obj: object) -> None:
    path.write_text(json.dumps(sanitize(obj), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _redacted_case(c: Case) -> dict:
    d = json.loads(c.model_dump_json())
    for k in ("expected", "observed", "reason"):
        if d.get(k):
            d[k] = redact(d[k])
    return d


def render_markdown(result: CheckResult, cases: list[Case]) -> str:
    lines = [
        f"# {result.check_id} · {result.technical_result.value}",
        "",
        f"- Objetivo: `{result.target_id}` / alcance `{result.scope_id}`",
        f"- Método: {result.method} · origen de evidencia: {result.evidence_origin.value}",
        f"- Revisión humana: {result.human_review_status.value} · conclusión legal: {result.legal_conclusion}",
        f"- Cobertura: {result.coverage.executed}/{result.coverage.planned} ejecutados "
        f"({result.coverage.passed} ok, {result.coverage.failed} fallos, "
        f"{result.coverage.review_required} a revisar, {result.coverage.inconclusive} inconclusos, "
        f"{result.coverage.not_executed} no ejecutados)",
        "",
        f"Evidencia suficiente para el alcance técnico: {result.evidence_sufficient}",
        f"Bloqueos: {', '.join(result.acceptance_blockers) or 'ninguno'}",
        "## Hallazgos",
    ]
    if not result.findings:
        lines.append("Sin hallazgos. Esto no es una conclusión de cumplimiento.")
    for f in result.findings:
        lines += [
            f"### {f.rule_id} ({f.status})",
            f"- Esperado: {f.expected}",
            f"- Observado: {f.observed}",
            *([f"- Motivo: {f.reason_code.value}"] if f.reason_code else []),
            *([f"- Revisión aportada ({f.review.status}): {f.review.decision} por {f.review.reviewer or '—'} el {f.review.date or '—'}"
               f"{', vence ' + f.review.expires_on if f.review.expires_on else ''} (sin verificar)"] if f.review else []),
            f"- Evidencia: {', '.join(f.evidence_ids) or '—'}",
            f"- Recomendación: {f.recommendation or '—'}",
        ]
    lines += ["", "## Casos"]
    for c in cases:
        lines.append(f"- `{c.case_id}` [{c.status.value}] {c.rule_id}: {c.observed or c.reason or ''}")
    lines += ["", "## Límites"]
    lines += [f"- {x}" for x in result.limitations] or ["- Ninguno declarado."]
    return redact("\n".join(lines)) + "\n"


def write_report(
    reports_root: Path,
    result: CheckResult,
    cases: list[Case],
    context: dict,
    evidence_manifest: list[dict] | None = None,
    artifacts: dict[str, bytes] | None = None,
    *, remediation: bool = False,
) -> Path:
    """Escribe context/cases/result/evidence-manifest/report.md bajo <reports_root>/<report_id>."""
    with publication(reports_root, result.report_id) as staged:
        _write_files(staged, result, cases, context, evidence_manifest, artifacts)
        if remediation:
            from .remediation.repository import seal
            seal(staged, result.report_id, cases)
    return Path(reports_root) / result.report_id


@contextmanager
def publication(reports_root, report_id):
    if str(uuid.UUID(report_id)) != report_id:
        raise ValueError("identificador inválido")
    out = Path(reports_root) / report_id
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".writing-") as tmp:
        staged = Path(tmp) / "report"
        staged.mkdir()
        yield staged
        index = {p.relative_to(staged).as_posix(): sha256_bytes(p.read_bytes())
                 for p in staged.rglob("*") if p.is_file()}
        (staged / "files.sha256.json").write_text(json.dumps(index, sort_keys=True), encoding="utf8")
        if out.exists():
            raise FileExistsError(out)
        staged.rename(out)


def _write_files(out, result, cases, context, evidence_manifest, artifacts):
    (out / "evidence-redacted").mkdir()
    _dump(out / "context.json", context)
    _dump(out / "cases.json", [_redacted_case(c) for c in cases])
    _dump(out / "result.json", json.loads(result.model_dump_json()))
    manifest = [dict(e) for e in evidence_manifest or []]
    for name, raw in (artifacts or {}).items():
        text = raw.decode("utf-8", "replace")
        if Path(name).name != name or ":" in name or name in ("", ".", "..") or "\\" in name:
            raise ValueError("nombre de artefacto inválido")
        redacted = redact(text).encode("utf8")
        (out / "evidence-redacted" / name).write_bytes(redacted)
        for e in manifest:
            if e.get("file") == f"evidence-redacted/{name}":
                e["redacted_sha256"] = sha256_bytes(redacted)
                e["redaction_kinds"] = find_kinds(text)
    _dump(out / "evidence-manifest.json", manifest)
    (out / "report.md").write_text(render_markdown(result, cases), encoding="utf-8")


def read_report(reports_root: Path, report_id: str, *, target=None, scopes=None, checks=None) -> dict:
    """Verifica la copia completa antes de devolver los mismos bytes comprobados."""
    from .config import read_bounded, resolve_in_scope
    if str(uuid.UUID(report_id)) != report_id:
        raise ValueError("identificador inválido")
    folder = resolve_in_scope(reports_root, report_id)
    if folder != Path(reports_root).resolve() / report_id:
        raise ValueError("ruta inválida")

    def read(name, maximum):
        p = resolve_in_scope(folder, name)
        if p != folder / name or not p.is_file():
            raise ValueError("archivo inválido")
        return read_bounded(p, maximum)

    index = json.loads(read("files.sha256.json", 2**20))
    if not isinstance(index, dict) or "result.json" not in index or len(index) > 4096:
        raise ValueError("índice incompleto")
    budget = 256 * 1024**2
    for name, expected in index.items():
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError("ruta inválida en el índice")
        raw = read(name, budget)
        budget -= len(raw)
        if sha256_bytes(raw) != expected:
            raise ValueError("huella distinta")
        if name == "result.json":
            result = json.loads(raw)
    if (not isinstance(result, dict) or result.get("report_id") != report_id
            or target is not None and target != result.get("target_id")
            or scopes is not None and result.get("scope_id") not in scopes
            or checks is not None and "check_id" in result and result["check_id"] not in checks
            or checks is not None and not set(result.get("modules", {})).issubset(checks)
            or checks is not None and not set(result.get("sub_reports", {})).issubset(checks)):
        raise ValueError("reporte fuera de alcance")
    return sanitize(result)
