"""Exporta los contratos técnicos desde la copia temporal del contenedor."""
import asyncio
import json
from pathlib import Path
from mcp import Client
from verificador_mcp import contracts
from verificador_mcp.config import load_profile
from verificador_mcp.project import ProjectResult
from verificador_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "schemas/technical"


def save(name, data):
    (OUT / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


async def main():
    for model in (contracts.CardRequest, contracts.CardResult, contracts.CheckRequest,
                  contracts.CheckResult, contracts.ControlRequest, contracts.ControlResult,
                  contracts.SurfaceRequest, ProjectResult):
        save(model.__name__ + ".schema.json", model.model_json_schema())
    async with Client(create_server(load_profile(ROOT / "examples/demo/target.toml"))) as client:
        tool = next(item for item in (await client.list_tools()).tools if item.name == "analyze_project_compliance")
        save(tool.name + ".json", tool.model_dump(by_alias=True, mode="json"))


if __name__ == "__main__":
    asyncio.run(main())

