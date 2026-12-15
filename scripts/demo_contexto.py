"""Demostración local con dos hallazgos de la misma regla en componentes distintos."""
import asyncio
import json
import shutil
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]


async def main():
    with tempfile.TemporaryDirectory() as folder:
        sample = Path(folder) / "demo"
        shutil.copytree(ROOT / "examples/contexto", sample, ignore=shutil.ignore_patterns("reports"))
        params = StdioServerParameters(command="/usr/local/bin/verificador-mcp", env={"PYTHONPATH": str(Path(__file__).resolve().parents[1]/"src")}, args=[
            "--profile", str(sample / "target.toml")])
        async with Client(params) as client:
            async def call(name, **arguments):
                result = await client.call_tool(name, dict(target_id="contexto-demo", scope_id="demo", **arguments))
                if result.is_error:
                    raise RuntimeError(f"Falló {name}")
                return result.structured_content

            result = await call("validate_password_storage", reference_set_id="demo")
            rid = result["report_id"]
            plan = await call("generate_remediation_plan", report_ids=[rid])
            examples = {}
            for task in plan["tasks"]:
                if task["rule_id"] != "M04.FAST_HASH":
                    continue
                args = dict(report_id=rid, item_id=task["item_id"])
                examples[task["component"]] = {
                    "guide": await call("get_remediation", **args),
                    "changes": await call("suggest_code_changes", **args),
                    "tests": await call("generate_remediation_tests", **args, format="native_outline")
                }
            if set(examples) != {"api", "backend"}:
                raise RuntimeError("Comprobar la huella del ejemplo y los archivos de la muestra")
            print(json.dumps(dict(result=result["technical_result"], plan=plan, examples=examples),
                             ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
