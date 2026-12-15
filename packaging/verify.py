"""Inspección de candidatos de distribución. Nunca genera paquetes.

Uso dentro de la imagen de desarrollo: python verify.py [carpeta] [--sin-imagen]
(la carpeta por defecto es /candidate). Devuelve código 0 si el candidato cumple la política.
"""
from pathlib import Path
import hashlib
import json
import re
import sys
import tarfile

POLICY = json.loads(Path(__file__).with_name("allowlist.json").read_bytes())
LINK = re.compile(r"\]\(([^)\s]+)\)")


def glob_regex(pattern: str) -> re.Pattern:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


def matches(path: str, patterns) -> bool:
    return any(glob_regex(p).match(path) for p in patterns)


def _files(folder: Path) -> list[str]:
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if not p.is_dir() or p.is_symlink())


def check_selection(folder: Path) -> None:
    allowed = set(POLICY["required"]) | set(POLICY["optional"]) | set(POLICY.get("required_dirs", []))
    expected = set(POLICY["required"]) | set(POLICY.get("required_dirs", []))
    actual = {path.name for path in folder.iterdir()}
    if not expected <= actual <= allowed:
        raise ValueError("Selección no autorizada o incompleta")
    for name in POLICY["required"] + POLICY["optional"]:
        path = folder / name
        if path.exists() and (path.is_symlink() or not path.is_file() or not path.stat().st_size):
            raise ValueError("Entrada inválida")
    for name in POLICY.get("required_dirs", []):
        path = folder / name
        if path.is_symlink() or not path.is_dir():
            raise ValueError("Entrada inválida")


def check_tree(folder: Path) -> None:
    top = set(POLICY["required"]) | set(POLICY["optional"])
    for rel in _files(folder):
        path = folder / rel
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Entrada inválida en el árbol: {rel}")
        if rel in top:
            continue
        if matches(rel, POLICY.get("forbidden_tree", [])) or not matches(rel, POLICY.get("tree", [])):
            raise ValueError(f"Archivo no autorizado en el árbol: {rel}")


def check_checksums(folder: Path) -> None:
    checksums = {}
    for line in (folder / "SHA256SUMS").read_text(encoding="utf8").splitlines():
        digest, name = line.split("  ", 1)
        if name in checksums:
            raise ValueError("Entrada repetida")
        checksums[name] = digest
    if set(checksums) != set(_files(folder)) - {"SHA256SUMS"}:
        raise ValueError("Índice incompleto")
    for name, expected_digest in checksums.items():
        with (folder / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected_digest:
                raise ValueError("Huella incorrecta")


def check_documents(folder: Path) -> None:
    forbidden = POLICY.get("forbidden_text", [])
    for rel in _files(folder):
        if not rel.endswith(".md") or rel.startswith("fuente/"):
            continue
        text = (folder / rel).read_text(encoding="utf8")
        for word in forbidden:
            if word in text:
                raise ValueError(f"Referencia de desarrollo en {rel}: {word}")
        for target in LINK.findall(text):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("#"):
                continue
            path = target.split("#", 1)[0]
            resolved = (folder / rel).parent / path
            try:
                resolved.resolve().relative_to(folder.resolve())
            except ValueError:
                raise ValueError(f"Enlace fuera del candidato en {rel}: {target}") from None
            if not resolved.exists():
                raise ValueError(f"Enlace roto en {rel}: {target}")


def _layer_paths(archive: tarfile.TarFile, layers):
    """Aplica las capas en orden (incluidos whiteouts) y devuelve las rutas finales y /etc/passwd."""
    present: set[str] = set()
    passwd = None
    for layer in layers:
        stream = archive.extractfile(layer)
        if stream is None:
            raise ValueError("Capa ausente en image.tar")
        with tarfile.open(fileobj=stream, mode="r|*") as tar:
            for member in tar:
                name = member.name[2:] if member.name.startswith("./") else member.name
                name = name.lstrip("/").rstrip("/")
                parent, _, base = name.rpartition("/")
                if base == ".wh..wh..opq":
                    present = {p for p in present if not p.startswith(parent + "/")}
                elif base.startswith(".wh."):
                    gone = (parent + "/" if parent else "") + base[4:]
                    present = {p for p in present if p != gone and not p.startswith(gone + "/")}
                else:
                    present.add(name)
                    if name == "etc/passwd" and member.isfile():
                        passwd = tar.extractfile(member).read().decode("utf8")
    return present, passwd


def check_image(folder: Path) -> None:
    with tarfile.open(folder / "image.tar", "r:*") as archive:
        images = json.load(archive.extractfile("manifest.json"))
        if len(images) != 1 or images[0].get("RepoTags") != [POLICY["image"]]:
            raise ValueError("Etiqueta de imagen distinta")
        config = json.load(archive.extractfile(images[0]["Config"]))
        os_name, arch = POLICY["platform"].split("/")
        if config.get("os") != os_name or config.get("architecture") != arch:
            raise ValueError("Plataforma de imagen distinta")
        settings = config.get("config") or {}
        if (settings.get("Labels") or {}).get("org.opencontainers.image.version") != POLICY["version"]:
            raise ValueError("Versión de imagen distinta")
        present, passwd = _layer_paths(archive, images[0]["Layers"])
    root = POLICY["image_root"]
    for excluded in POLICY["exclude_image_paths"]:
        if any(p == root + excluded.rstrip("/") or p.startswith(root + excluded) for p in present):
            raise ValueError(f"Contenido de imagen no autorizado: {excluded}")
    for required in POLICY["runtime_required"]:
        if root + required not in present:
            raise ValueError(f"Contenido de imagen incompleto: {required}")
    user = str(settings.get("User") or "")
    uid = user if user.isdigit() else None
    for line in (passwd or "").splitlines():
        fields = line.split(":")
        if len(fields) > 2 and fields[0] == user:
            uid = fields[2]
    if uid != str(POLICY["image_uid"]):
        raise ValueError("Usuario de imagen distinto")


def verify(folder, check_image_content: bool = True):
    folder = Path(folder)
    check_selection(folder)
    check_tree(folder)
    check_checksums(folder)
    check_documents(folder)
    if check_image_content:
        check_image(folder)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    try:
        verify(Path(args[0] if args else "/candidate"), "--sin-imagen" not in sys.argv)
    except ValueError as error:
        print(f"Candidato rechazado: {error}", file=sys.stderr)
        raise SystemExit(1)
    print("Candidato conforme a la política")
