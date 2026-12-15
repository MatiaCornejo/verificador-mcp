"""Contratos publicados y documentación contra el servidor de la imagen de desarrollo."""
import asyncio
import json
from pathlib import Path

from mcp import Client
import pytest

from verificador_mcp.config import load_profile
from verificador_mcp.registry import TOOL_BY_CHECK
from verificador_mcp.server import create_server

ROOT = Path(__file__).resolve().parents[2]
ADDITIONAL = {"get_remediation", "generate_remediation_plan", "suggest_code_changes",
              "generate_remediation_tests", "verify_remediation"}
BASE = set(TOOL_BY_CHECK.values()) | {
    "list_validation_capabilities", "get_global_policy", "get_input_template",
    "get_evidence_template", "validate_input_file", "plan_verification",
    "validate_priority_card", "validate_control", "validate_surface_coverage",
    "validate_control_traceability"}


@pytest.mark.parametrize("aggregate,remediation", [(False, False), (True, False), (False, True), (True, True)])
def test_registration_and_contracts(aggregate, remediation):
    profile = load_profile(ROOT / "examples/demo/target.toml")
    profile.project_analysis_enabled = aggregate
    profile.remediation_enabled = remediation
    expected = BASE.copy()
    if aggregate:
        expected.add("analyze_project_compliance")
    if remediation:
        expected.update(ADDITIONAL)

    async def inspect():
        async with Client(create_server(profile)) as client:
            tools = (await client.list_tools()).tools
            assert len(tools) == len(expected)
            assert {tool.name for tool in tools} == expected
            for tool in tools:
                assert (ROOT / "docs/tools" / f"{tool.name}.md").is_file()
                assert "target_id" in tool.input_schema["properties"]
                if tool.name in ADDITIONAL:
                    for side, actual in [("input", tool.input_schema), ("output", tool.output_schema)]:
                        path = ROOT / "schemas/remediation/v1" / f"{tool.name}.{side}.json"
                        assert actual == json.loads(path.read_bytes())
                if tool.name == "analyze_project_compliance":
                    saved = json.loads((ROOT / "schemas/technical/analyze_project_compliance.json").read_bytes())
                    assert tool.input_schema == saved["inputSchema"]
                    assert tool.output_schema == saved["outputSchema"]
            result = await client.call_tool("list_validation_capabilities", {"target_id": "demo"})
            assert not result.is_error
            assert result.structured_content["product_version"] == "1.0"
            assert ("remediation" in result.structured_content) == remediation
    asyncio.run(inspect())


def test_tool_reference_is_complete():
    assert {file.stem for file in (ROOT / "docs/tools").glob("*.md")} == BASE | ADDITIONAL | {"analyze_project_compliance"}

