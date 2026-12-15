"""Carga y consulta del catálogo versionado (SPEC §9, §29)."""
from __future__ import annotations

import json
from functools import cached_property
from pathlib import Path


class Catalog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.raw: dict = json.loads(self.path.read_text(encoding="utf-8"))

    @cached_property
    def points(self) -> dict[str, dict]:
        return {p["point_id"]: p for p in self.raw["points"]}

    @cached_property
    def controls(self) -> dict[str, dict]:
        return {c["control_id"]: c for c in self.raw["legal_controls"]}

    @cached_property
    def families(self) -> dict[str, dict]:
        return {f["mapping_id"]: f for f in self.raw["traceability_families"]}

    def points_for_card(self, card_id: str) -> list[dict]:
        return [p for p in self.points.values() if p["card_id"] == card_id]

    def points_for_check(self, check_id: str) -> list[dict]:
        return [p for p in self.points.values() if check_id in p["check_ids"]]

    def validate_point_ids(self, card_id: str, point_ids: list[str]) -> list[str]:
        """IDs que no pertenecen a la ficha o al catálogo (SPEC §28.1)."""
        return [
            pid
            for pid in point_ids
            if pid not in self.points or self.points[pid]["card_id"] != card_id
        ]

    def integrity_errors(self) -> list[str]:
        """Comprobaciones de integridad del catálogo contra sus propios conteos."""
        errs: list[str] = []
        counts = self.raw["counts"]
        kinds = [p["source_kind"] for p in self.raw["points"]]
        if kinds.count("implementation_property") != counts["implementation_properties"]:
            errs.append("conteo de propiedades I no coincide")
        if kinds.count("test_scenario") != counts["test_scenarios"]:
            errs.append("conteo de escenarios P no coincide")
        if len(self.points) != len(self.raw["points"]):
            errs.append("point_id duplicado")
        if len(self.controls) != counts["legal_controls"]:
            errs.append("conteo de controles C no coincide")
        if len(self.families) != counts["traceability_families"]:
            errs.append("conteo de familias TR no coincide")
        return errs
