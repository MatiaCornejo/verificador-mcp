"""Catálogo distribuido con el paquete. Las semillas todavía exigen revisión editorial."""
from __future__ import annotations

import hashlib
import json
from importlib.resources import files
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from ..contracts import Strict
from ..registry import implemented_checks

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class Guide(Strict):
    rule_id: Text
    guide_version: Text
    language: Literal["es"]
    owner_role: Text
    default_priority: Literal["P0", "P1", "P2", "P3"]
    effort: Literal["S", "M", "L", "unknown"]
    action: Literal["fix_control"]
    summary: Text
    preconditions: list[Text] = Field(min_length=1)
    steps: list[Text] = Field(min_length=1)
    acceptance: list[Text] = Field(min_length=1)
    required_evidence: list[Text] = Field(min_length=1)
    test_refs: list[Text] = Field(min_length=3)
    dependencies: list[Text]
    stack_variants: list[Text]
    rollback: Text
    review_roles: list[Text]
    limitations: list[Text]


class Catalog(Strict):
    version: Text
    actions: dict[Text, Text]
    pilot: Guide


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Clave duplicada en el catálogo de remediación")
    return obj


def load_catalog() -> tuple[Catalog, str]:
    raw = files(__package__).joinpath("guides.json").read_bytes()
    catalog = Catalog.model_validate(json.loads(raw, object_pairs_hook=unique_keys))
    current = [r.rule_id for m in implemented_checks().values() for r in m.rules]
    if len(current) != len(set(current)) or set(current) != set(catalog.actions):
        raise ValueError("El catálogo de remediación y el registro no coinciden")
    if catalog.pilot.rule_id not in catalog.actions or len(set(catalog.pilot.test_refs)) < 3:
        raise ValueError("Ficha piloto incompleta")
    return catalog, "sha256:" + hashlib.sha256(raw).hexdigest()
