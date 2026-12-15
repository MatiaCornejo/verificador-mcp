"""Regenera templates/{organization,project}.template.json y *.campos.json desde inputs.SPECS (única fuente)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from verificador_mcp.inputs import build_template  # noqa: E402

for level in ("organization", "project"):
    t = build_template(level)
    (ROOT / "templates" / f"{level}.template.json").write_text(json.dumps(t["template"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (ROOT / "templates" / f"{level}.campos.json").write_text(json.dumps(t["fields"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(level, len(t["fields"]), "campos")
