from __future__ import annotations

from pathlib import Path

from sharkit.config.policy import load_policy
from sharkit.mcp import resources as mcp_resources
from sharkit.mcp import server as mcp_server
from sharkit.tools.base import ExecutionContext, OptionDefinition, Result, Tool, ToolMetadata
from sharkit.tools.registry import ToolRegistry


class EchoTool(Tool):
    metadata = ToolMetadata(
        name="echo",
        description="Echo tool",
        category="osint.recon.test",
        author="test",
        version="0.0.1",
        examples=["sharkit run echo --target example.com"],
        tags=["demo", "echo"],
    )

    def get_options(self) -> dict[str, OptionDefinition]:
        return {
            "target": OptionDefinition(
                name="target", description="Target", required=True
            )
        }

    def execute(self, context: ExecutionContext) -> Result:
        return Result(success=True, data={"result": "ok"})


def _registry() -> ToolRegistry:
    reg = ToolRegistry()
    reg.register_tool(EchoTool, "osint/recon/test/echo")
    return reg


def test_load_policy_defaults_when_missing(tmp_path: Path) -> None:
    policy = load_policy(tmp_path)
    assert policy.denied == frozenset()
    assert policy.allowed is None
    assert policy.max_safety == "moderate"


def test_load_policy_reads_fields(tmp_path: Path) -> None:
    (tmp_path / "policy.toml").write_text(
        '[tools]\ndeny=["echo"]\nallow=["echo","dns_lookup"]\nmax_safety="safe"\n',
        encoding="utf-8",
    )
    policy = load_policy(tmp_path)
    assert policy.denied == frozenset({"echo"})
    assert policy.allowed == frozenset({"echo", "dns_lookup"})
    assert policy.max_safety == "safe"
    assert policy.allows("safe", "dns_lookup") is True
    assert policy.allows("moderate", "dns_lookup") is False
    assert policy.allows("safe", "echo") is False


def test_resource_documents_respect_visible_tools() -> None:
    reg = _registry()
    names = mcp_server.tool_paths_by_name(reg)
    categories = mcp_resources.categories_document(reg, names)
    assert "echo" in categories
    assert "osint" in categories

    tool = mcp_resources.tool_document("echo", reg, names)
    assert tool is not None
    assert "sharkit run echo --target example.com" in tool
    assert "demo, echo" in tool

    recipe = mcp_resources.resource_document("sharkit://recipes/domain", reg, names)
    assert recipe is not None
    assert "whois_lookup" in recipe

    assert mcp_resources.resource_document("sharkit://tools/nope", reg, names) is None
