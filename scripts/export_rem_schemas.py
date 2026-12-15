"""Exporta los contratos que recibe un cliente MCP con REM activado."""
import asyncio
import json
from pathlib import Path

from mcp import Client
from verificador_mcp.config import load_profile
from verificador_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[1]


async def main():
    folder = ROOT / "schemas/remediation/v1"
    folder.mkdir(parents=True, exist_ok=True)
    profile = load_profile(ROOT / "examples/credenciales/target.toml")
    async with Client(create_server(profile)) as client:
        names = {"get_remediation", "generate_remediation_plan", "suggest_code_changes",
                 "generate_remediation_tests", "verify_remediation"}
        for tool in (await client.list_tools()).tools:
            if tool.name not in names:
                continue
            for label, schema in (("input", tool.input_schema), ("output", tool.output_schema)):
                if not schema or not schema.get("properties"):
                    raise ValueError(tool.name)
                path = folder / f"{tool.name}.{label}.json"
                path.write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
            names.remove(tool.name)
        if names:
            raise ValueError(names)


if __name__ == "__main__":
    asyncio.run(main())
