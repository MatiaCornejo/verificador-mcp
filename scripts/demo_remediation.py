"""Ejemplo de cliente stdio. Solo utiliza una copia temporal de los casos sintéticos."""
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
        sample = Path(folder) / "sample"
        shutil.copytree(ROOT / "examples/credenciales", sample, ignore=shutil.ignore_patterns("reports"))
        params = StdioServerParameters(command="/usr/local/bin/verificador-mcp", env={"PYTHONPATH": str(Path(__file__).resolve().parents[1]/"src")},
                                       args=["--profile", str(sample / "target.toml")])
        async with Client(params) as client:
            async def call(name, **kwargs):
                result = await client.call_tool(name, {"target_id":"credenciales-demo", "scope_id":"demo", **kwargs})
                if result.is_error:
                    raise RuntimeError(f"Error de herramienta: {name}")
                return result.structured_content

            reports = [await call("validate_password_storage", reference_set_id="demo", evidence_set_id=ev)
                       for ev in ("demo", "after")]
            a, b = [report["report_id"] for report in reports]
            plan = await call("generate_remediation_plan", report_ids=[a])
            task = next(t for t in plan["tasks"] if t["rule_id"] == "M04.FAST_HASH")
            selector = dict(item_id=task["item_id"], report_id=a)
            output = {
                "tools": len((await client.list_tools()).tools),
                "results": [report["technical_result"] for report in reports],
                "plan": plan,
                "guide": await call("get_remediation", **selector),
                "changes": await call("suggest_code_changes", **selector),
                "tests": await call("generate_remediation_tests", **selector),
                "comparison": await call("verify_remediation", before_report_id=a, after_report_id=b)
            }
            print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
