import importlib.util
import os
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("purge_reports", ROOT / "scripts" / "purge_reports.py")
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)


def report(root: Path, age_days: float, name: str | None = None, with_result=True) -> Path:
    d = root / (name or str(uuid.uuid4()))
    d.mkdir(parents=True)
    if with_result:
        r = d / "result.json"
        r.write_text("{}")
        t = time.time() - age_days * 86400
        os.utime(r, (t, t))
    return d


def test_purge_is_a_dry_run_by_default_and_only_touches_old_uuid_reports(tmp_path):
    old, new = report(tmp_path, 120), report(tmp_path, 5)
    other, noresult = report(tmp_path, 400, name="notas-del-operador"), report(tmp_path, 400, with_result=False)
    found = pr.purge(tmp_path, 90)
    assert found == [old] and old.exists()  # ensayo: no borra
    assert pr.purge(tmp_path, 90, execute=True) == [old]
    assert not old.exists() and new.exists() and other.exists() and noresult.exists()  # solo UUID con result.json y vencidos


def test_purge_rejects_nonsense_age_and_missing_root(tmp_path):
    import pytest

    with pytest.raises(ValueError):
        pr.purge(tmp_path, 0)
    assert pr.purge(tmp_path / "no-existe", 30) == []
