"""Índice de ocurrencias e integridad de las entradas que consume el piloto."""
from __future__ import annotations

import hashlib
import json
import unicodedata
from pathlib import Path
from uuid import UUID

from ..config import TargetProfile, resolve_in_scope
from ..contracts import Case, CheckResult
from ..registry import get_check

FILES = ("context.json", "cases.json", "result.json", "evidence-manifest.json", "remediation-index.json")
MAX_SIZE = 16 * 1024 * 1024


def item_id(report_id: str, case: Case) -> str:
    identity = json.dumps(["rem/1.0", report_id, case.case_id, case.rule_id],
                          ensure_ascii=False, separators=(",", ":"))
    return "ri_" + hashlib.sha256(unicodedata.normalize("NFC", identity).encode()).hexdigest()


def index_for(report_id: str, cases: list[Case]) -> dict:
    items = [{"item_id": item_id(report_id, c), "rule_id": c.rule_id, "status": c.status.value}
             for c in cases]
    if len({i["item_id"] for i in items}) != len(items):
        raise ValueError("Identidad de caso duplicada")
    return {"version": "rem/1.0", "report_id": report_id, "items": items}


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def seal(out: Path, report_id: str, cases: list[Case]) -> None:
    (out / FILES[-1]).write_text(json.dumps(index_for(report_id, cases)), encoding="utf-8")
    hashes = {name: _digest((out / name).read_bytes()) for name in FILES}
    (out / "report-integrity.json").write_text(json.dumps(hashes), encoding="utf-8")


def read_source(profile: TargetProfile, target: str, scope: str, report_id: str, *, budget=None):
    """Solo expedientes M completos del perfil. Nunca devolver texto libre del expediente."""
    try:
        if profile.report_scopes is not None and scope not in profile.report_scopes:
            raise ValueError
        if target != profile.target_id or str(UUID(report_id)) != report_id:
            raise ValueError
        root = resolve_in_scope(profile.reports_root, report_id)
        if root != profile.reports_root.resolve() / report_id:
            raise ValueError

        if budget is None:
            budget = [64 * 1024**2]

        def read(name):
            path = resolve_in_scope(root, name)
            if path != root / name or not path.is_file():
                raise ValueError
            with path.open("rb") as stream:
                raw = stream.read(min(MAX_SIZE, budget[0]) + 1)
            budget[0] -= len(raw)
            if len(raw) > MAX_SIZE or budget[0] < 0:
                raise ValueError
            return raw

        data = {name: read(name) for name in FILES}
        result = CheckResult.model_validate_json(data["result.json"])
        if (result.report_id != report_id or result.target_id != target or result.scope_id != scope
                or result.check_id not in profile.allowed_checks or result.schema_version != "2.2"):
            raise ValueError
        hashes = json.loads(read("report-integrity.json"))
        if hashes != {k: _digest(v) for k, v in data.items()}:
            raise ValueError
        ctx = json.loads(data["context.json"])
        if ctx["target_id"] != target or ctx["scope_id"] != scope or ctx["artifact_revision"] != result.artifact_revision:
            raise ValueError
        raw_cases = json.loads(data["cases.json"])
        if not isinstance(raw_cases, list) or len(raw_cases) > 10000:
            raise ValueError
        cases = [Case.model_validate(c) for c in raw_cases]
        from .technology import Technology
        technologies = ctx.get("technology_by_case", {})
        if not isinstance(technologies, dict) or not set(technologies) <= {c.case_id for c in cases}:
            raise ValueError
        for entry in technologies.values():
            Technology.model_validate(entry)
        keys = ctx.get("comparison_keys", {})
        if not isinstance(keys, dict) or any(not isinstance(k, str) or len(k) != 64 for k in keys.values()):
            raise ValueError
        rules = {r.rule_id: r for r in get_check(result.check_id).rules}
        if any(c.rule_id not in rules for c in cases) or index_for(report_id, cases) != json.loads(data[FILES[-1]]):
            raise ValueError
        return result, ctx, cases, rules
    except (OSError, KeyError, ValueError, TypeError, RecursionError):
        raise ValueError("REPORT_UNAVAILABLE") from None
