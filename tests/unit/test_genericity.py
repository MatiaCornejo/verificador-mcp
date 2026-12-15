"""El verificador sirve para cualquier proyecto: ni el código, ni los docs, ni los tests, ni las plantillas o catálogos nombran un proyecto
o plataforma de ejemplo (plan, principio de genericidad). Lo específico de un proyecto vive fuera del repositorio, en sus notas y referencias."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN = ("lunarscan", "supabase", "obsidian")
SKIP_DIRS = {".venv", "__pycache__", ".pytest_cache", ".git", "node_modules"}
TEXT = {".py", ".md", ".json", ".toml", ".yml", ".yaml", ".sh", ".txt", ".lock", ".sql", ".js", ".ts", ".dart", ".xml", ".cfg", ".ini", ".tex", ".env"}
THIS = Path(__file__).resolve()


def hits(base: Path) -> list[str]:
    out = []
    for f in sorted(base.rglob("*")):
        if not f.is_file() or f == THIS or SKIP_DIRS & set(f.relative_to(ROOT).parts) or (f.suffix.lower() not in TEXT and f.name not in {"Dockerfile", "README"}):
            continue
        if f.stat().st_size > 3_000_000:
            continue
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if any(re.search(rf"\b{w}\b", line, re.I) for w in FORBIDDEN):
                out.append(f"{f.relative_to(ROOT)}:{n}")
    return out


def test_src_names_no_example_project_or_platform():
    assert not hits(ROOT / "src"), hits(ROOT / "src")


def test_the_whole_repository_names_no_example_project_or_platform():
    found = hits(ROOT)
    assert not found, f"contenido específico de un proyecto en el repositorio (muévalo a las notas del proyecto, fuera del repo): {found[:10]}"
