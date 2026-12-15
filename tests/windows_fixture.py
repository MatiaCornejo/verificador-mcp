"""Dobles de proceso para Windows. Solo datos de prueba, sin shell ni llamadas externas."""
import functools
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


@functools.lru_cache(maxsize=1)
def binary():
    d = tempfile.TemporaryDirectory(prefix="rem-fixture-")
    exe = Path(d.name) / "fixture.exe"
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(compiler), "/nologo", "/out:" + str(exe),
                    str(Path(__file__).with_name("fixture.cs"))], check=True, capture_output=True)
    return d, exe


def install(path, rc=0):
    _, exe = binary()
    shutil.copyfile(exe, path)
    path.with_suffix(".rc").write_text(str(rc), encoding="ascii")
