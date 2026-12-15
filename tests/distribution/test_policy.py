import importlib.util
from pathlib import Path
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("release_policy", ROOT / "packaging/verify.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def test_image_separation():
    dockerfile = (ROOT / "docker/Dockerfile").read_text()
    runtime, development = dockerfile.split("FROM runtime AS development")
    assert "requirements-dev.lock" not in runtime and "requirements-dev.lock" in development
    assert "pytest==" not in (ROOT / "requirements.lock").read_text()
    assert "pytest==" in (ROOT / "requirements-dev.lock").read_text()
    copies = [line.split()[1] for line in runtime.splitlines() if line.startswith("COPY ")]
    assert copies == ["requirements.lock", "src/verificador_mcp", "catalogs", "docker/entrypoint.sh"]
    assert "src/verificador_mcp/manifest.py" in (ROOT / ".dockerignore").read_text().splitlines()
    for name, service, target in [("docker-compose.yml","verificador","runtime"),
                                  ("compose.lab.yml","laboratorio","runtime"),
                                  ("compose.dev.yml","mantenimiento","development")]:
        config = yaml.safe_load((ROOT / name).read_text())["services"][service]
        assert config["build"]["target"] == target
        assert config["read_only"]
        assert not config.get("ports")
        assert not any("docker.sock" in mount for mount in config["volumes"])


@pytest.mark.parametrize("extra", ["tests", "docs", ".env", "CLAUDE.md", "scripts", "reports", "private.pem"])
def test_extra_rejected(tmp_path, extra):
    for filename in policy.POLICY["required"]:
        (tmp_path / filename).write_text("fixture")
    (tmp_path / extra).write_text("unexpected")
    with pytest.raises(ValueError, match="Selección"):
        policy.verify(tmp_path)


def test_missing_rejected(tmp_path):
    with pytest.raises(ValueError, match="Selección"):
        policy.verify(tmp_path)

