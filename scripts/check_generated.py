"""Contrasta material regenerado en una copia efímera y conserva los candidatos."""
from pathlib import Path
import shutil
import json

out = Path("/out/candidatos")
errors = []
for folder in ["templates", "schemas", "docs/tools", "catalogs/standards"]:
    root = Path(folder)
    shutil.copytree(root, out / folder)
    reference = Path("/input") / folder
    paths = {file.relative_to(base) for base in (root, reference) for file in base.rglob("*") if file.is_file()}
    for name in sorted(paths):
        def read(base):
            file = base / name
            if not file.exists():
                return None
            if file.suffix != ".json":
                return file.read_text(encoding="utf8").strip()
            data = json.loads(file.read_bytes())
            if file.name == "MANIFEST.json":
                data.pop("generated_at", None)
                data.pop("note", None)
            return data
        if read(reference) != read(root):
            errors.append(str(root / name))
Path("/out/diferencias.json").write_text(json.dumps(errors, indent=2), encoding="utf8")
if errors:
    raise SystemExit("Revisar diferencias generadas en " + ", ".join(errors))
print("Material generado consistente")

