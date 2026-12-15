"""Generador de la distribución de usuario: candidato, política e imagen simulada.

No invoca Docker ni crea la distribución real. La imagen es un tar sintético con la forma de `docker save`.
"""
import importlib.util
import io
import json
import shutil
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "packaging" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policy = _load("release_policy_tree", "verify.py")
builder = _load("release_builder", "build_release.py")
POLICY = policy.POLICY
INVENTORY = {"python": "3.12.0", "machine": "x86_64",
             "python_packages": [{"name": "mcp", "version": "0.0", "license": "MIT", "homepage": ""}],
             "debian_packages": [{"name": "libc6", "version": "0", "copyright": "/usr/share/doc/libc6/copyright"}]}
GATES = {"status": "passed", "image_id": "sha256:" + "0" * 64, "smoke": None}


def _member(tar, name, data=b"x"):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _layer(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files:
            _member(tar, name, data)
    return buffer.getvalue()


def fake_image(path, uid=10001, extra=(), missing=(), label="1.0", tag="verificador-mcp:1.0", arch="amd64", layers=None):
    passwd = f"root:x:0:0::/root:/bin/sh\nverificador:x:{uid}:{uid}::/home/verificador:/bin/sh\n".encode()
    base = [("etc/passwd", passwd)] + [(POLICY["image_root"] + r, b"x") for r in POLICY["runtime_required"] if r not in missing]
    base += [(name, b"x") for name in extra]
    layers = [base] + list(layers or [])
    config = {"os": "linux", "architecture": arch,
              "config": {"User": "verificador", "Labels": {"org.opencontainers.image.version": label}}}
    with tarfile.open(path, "w") as tar:
        names = []
        for index, files in enumerate(layers):
            names.append(f"blobs/sha256/layer{index}")
            _member(tar, names[-1], _layer(files))
        _member(tar, "blobs/sha256/config", json.dumps(config).encode())
        _member(tar, "manifest.json", json.dumps([{"Config": "blobs/sha256/config", "RepoTags": [tag], "Layers": names}]).encode())
    return path


@pytest.fixture(scope="module")
def candidate(tmp_path_factory):
    work = tmp_path_factory.mktemp("release")
    image = fake_image(work / "image.tar")
    return builder.assemble(ROOT, work / "candidate", image, INVENTORY, GATES)


@pytest.fixture
def copy(candidate, tmp_path):
    target = tmp_path / "candidate"
    shutil.copytree(candidate, target)
    return target


def test_candidate_passes_tree_checksums_documents_and_image(candidate):
    policy.verify(candidate)
    assert {p.name for p in candidate.iterdir()} == set(POLICY["required"]) | set(POLICY["required_dirs"])


def test_start_uses_prebuilt_image_and_user_compose(candidate):
    start = (candidate / "START.md").read_text(encoding="utf8")
    assert "docker load -i image.tar" in start and "--build" not in start and "Apache" in start
    assert "## 6. Ampliar" not in start and "## 7. Diagnóstico" in start and "## 1. Cargar y arrancar" in start
    service = yaml.safe_load((candidate / "compose.yml").read_text())["services"]["verificador"]
    assert service["image"] == POLICY["image"] and "build" not in service and service["pull_policy"] == "never"
    assert service["network_mode"] == "none" and service["read_only"] and not service.get("ports")
    assert "CONTAINER_NAME" in service["container_name"] and "HOST_UID" in service["user"]
    assert not any("docker.sock" in volume for volume in service["volumes"])
    profile = (candidate / "perfil.example.toml").read_text()
    assert "remediation_enabled = true" in profile and "project_analysis_enabled = true" in profile
    manifest = json.loads((candidate / "release-manifest.json").read_text())
    assert manifest["version"] == "1.0" and manifest["platform"] == "linux/amd64" and manifest["license"] == "Apache-2.0"
    assert manifest["copyright"] == "Matia Cornejo" and "Matia Cornejo" in (candidate / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf8")
    assert manifest["profile_defaults"]["remediation_enabled"] is True


def test_candidate_keeps_user_material_and_excludes_development(candidate):
    files = {p.relative_to(candidate).as_posix() for p in candidate.rglob("*") if p.is_file()}
    assert "fuente/src/verificador_mcp/manifest.py" not in files and "fuente/src/verificador_mcp/server.py" in files
    assert not any(f.startswith(("tests/", "scripts/", "packaging/")) or "/__pycache__/" in f for f in files)
    assert {f"contexto/{n}" for n in POLICY["context_files"]} <= files
    assert len([f for f in files if f.startswith("docs/herramientas/")]) == 28
    assert not any(f.endswith(".borrador.json") for f in files)
    for name in POLICY["context_files"]:
        text = (candidate / "contexto" / name).read_text(encoding="utf8")
        assert "Mantenimiento del proyecto" not in text and "usuario:" not in text
    assert "Apache License" in (candidate / "LICENSE").read_text() and (candidate / "fuente/LICENSE").is_file()
    notices = (candidate / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf8")
    assert "CC BY-SA 4.0" in notices and "no es el texto de la norma ISO" in notices and "mcp 0.0" in notices
    assert not list((candidate / "demo/reports").glob("*-*-*-*-*"))


@pytest.mark.parametrize("change, message", [
    (dict(uid=1000), "Usuario"),
    (dict(extra=["opt/verificador/tests/test_x.py"]), "no autorizado"),
    (dict(extra=["opt/verificador/verificador_mcp/manifest.py"]), "no autorizado"),
    (dict(missing=["verificador_mcp/server.py"]), "incompleto"),
    (dict(label="2.0"), "Versión"),
    (dict(arch="arm64"), "Plataforma"),
    (dict(tag="verificador-mcp:latest"), "Etiqueta"),
])
def test_image_defects_rejected(copy, change, message):
    fake_image(copy / "image.tar", **change)
    builder.write_sums(copy)
    with pytest.raises(ValueError, match=message):
        policy.verify(copy)


def test_whiteout_removes_development_path(copy):
    fake_image(copy / "image.tar", extra=["opt/verificador/tests/x.py"], layers=[[("opt/verificador/.wh.tests", b"")]])
    builder.write_sums(copy)
    policy.verify(copy)


@pytest.mark.parametrize("relative, content, message", [
    ("docs/mantenimiento.md", "Usa CONTINUIDAD_LINUX.md\n", "desarrollo"),
    ("docs/enlace.md", "[guía](../no-existe.md)\n", "Enlace roto"),
    ("docs/fuera.md", "[raíz](../../README.md)\n", "fuera del candidato"),
    ("tests/test_x.py", "x", "Selección"),
    ("fuente/tests/test_x.py", "x", "no autorizado"),
    ("fuente/src/verificador_mcp/manifest.py", "x", "no autorizado"),
    ("demo/reports/11111111-2222-3333-4444-555555555555/result.json", "{}", "no autorizado"),
    ("clientes/secreto.pem", "x", "no autorizado"),
])
def test_tree_and_document_defects_rejected(copy, relative, content, message):
    path = copy / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf8")
    builder.write_sums(copy)
    with pytest.raises(ValueError, match=message):
        policy.verify(copy, check_image_content=False)


def test_modified_file_breaks_checksums(copy):
    (copy / "START.md").write_text("alterado", encoding="utf8")
    with pytest.raises(ValueError, match="Huella"):
        policy.verify(copy, check_image_content=False)


def test_user_markers_balanced_in_sources():
    for name in ["README.md"] + POLICY["context_files"]:
        assert builder.user_sections((ROOT / name).read_text(encoding="utf8")).strip()
    with pytest.raises(ValueError):
        builder.user_sections("<!-- usuario:inicio -->\nsin cierre")
    with pytest.raises(ValueError):
        builder.user_sections("sin marcadores")


def test_zip_is_deterministic_and_prefixed(tmp_path):
    source = tmp_path / "src"
    (source / "a").mkdir(parents=True)
    (source / "a/uno.txt").write_text("1")
    (source / "SHA256SUMS").write_text("x")
    first, second = tmp_path / "1.zip", tmp_path / "2.zip"
    builder.make_zip(source, first)
    builder.make_zip(source, second)
    assert first.read_bytes() == second.read_bytes()
    names = zipfile.ZipFile(first).namelist()
    assert names == [f"{builder.FOLDER}/SHA256SUMS", f"{builder.FOLDER}/a/uno.txt"]


def test_gates_require_clean_suite_lab_and_docs(tmp_path):
    junit = tmp_path / "dev-x" / "junit.xml"
    junit.parent.mkdir()
    lab = tmp_path / "lab-y" / "resumen.json"
    lab.parent.mkdir()
    lab.write_text(json.dumps({"status": "passed", "image_id": "sha256:a", "runs": [{}] * 12}))

    def summary(failures, image="sha256:a", docs="consistent"):
        junit.write_text(f'<testsuites><testsuite tests="10" failures="{failures}" errors="0" skipped="1"/></testsuites>')
        args = type("A", (), dict(junit=junit, lab_summary=lab, lab_reports=300, image_id=image,
                                  docs_artifact="dev-z", docs_status=docs))
        return builder.gates_summary(args)["status"]

    assert summary(0) == "passed"
    assert summary(1) == "failed"
    assert summary(0, image="sha256:b") == "failed"
    assert summary(0, docs="differences") == "failed"


def test_release_script_requires_explicit_confirmation():
    script = (ROOT / "packaging/release.sh").read_text(encoding="utf8")
    assert 'confirm" != "$version"' in script and "--dry-run" in script
    assert "IMAGE_UID=\"$uid_image\"" in script and "verificador-mcp-smoke-" in script
    assert "docker.sock" not in script and "down -v" in script
