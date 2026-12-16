import json

import pytest

from sharkit.mcp import server as mcp_server
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)
from sharkit.tools.registry import ToolRegistry


class EchoMcpTool(Tool):
    metadata = ToolMetadata(
        name="echo",
        description="Echo the target back",
        category="testing",
        author="test",
        version="0.1.0",
        options={
            "target": OptionDefinition(
                name="target", description="What to echo", required=True
            ),
            "mode": OptionDefinition(
                name="mode",
                description="Echo mode",
                required=False,
                default="fast",
                choices=["fast", "slow"],
            ),
            "loud": OptionDefinition(
                name="loud", description="Shout", required=False, type="bool"
            ),
        },
    )

    def get_options(self) -> dict[str, OptionDefinition]:
        return dict(self.metadata.options)

    def execute(self, context: ExecutionContext) -> Result:
        return Result(
            success=True,
            data={
                "result": (
                    f"target={context.options.get('target')} "
                    f"mode={context.options.get('mode')} "
                    f"loud={context.options.get('loud')}"
                )
            },
        )


class BoomMcpTool(Tool):
    metadata = ToolMetadata(
        name="boom",
        description="Raises unexpectedly",
        category="testing",
        author="test",
        version="0.1.0",
    )

    def get_options(self) -> dict[str, OptionDefinition]:
        return {}

    def execute(self, context: ExecutionContext) -> Result:
        raise RuntimeError("kaboom")


class OtherScanTool(Tool):
    metadata = ToolMetadata(
        name="scan",
        description="Wants the same basename as another tool",
        category="testing",
        author="test",
        version="0.1.0",
    )

    def get_options(self) -> dict[str, OptionDefinition]:
        return {}

    def execute(self, context: ExecutionContext) -> Result:
        return Result(success=True, data={"result": "other"})


class ThirdScanTool(Tool):
    metadata = ToolMetadata(
        name="scan3",
        description="Third tool sharing the scan basename",
        category="testing",
        author="test",
        version="0.1.0",
    )

    def get_options(self) -> dict[str, OptionDefinition]:
        return {}

    def execute(self, context: ExecutionContext) -> Result:
        return Result(success=True, data={"result": "third"})


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))


def _registry(*pairs: tuple[type[Tool], str]) -> ToolRegistry:
    registry = ToolRegistry()
    for tool, path in pairs:
        registry.register_tool(tool, path)
    return registry


def test_option_schema_string() -> None:
    opt = OptionDefinition(name="ip", description="Target IP", required=True)
    schema = mcp_server.option_schema(opt)
    assert schema == {"type": "string", "description": "Target IP"}


def test_option_schema_choices() -> None:
    opt = OptionDefinition(
        name="type", description="Record type", choices=["A", "MX"]
    )
    schema = mcp_server.option_schema(opt)
    assert schema["enum"] == ["A", "MX"]
    assert schema["type"] == "string"


def test_option_schema_bool_with_default() -> None:
    opt = OptionDefinition(
        name="loud", description="Shout", type="bool", default="yes"
    )
    schema = mcp_server.option_schema(opt)
    assert schema["type"] == "boolean"
    assert schema["default"] is True


def test_tool_input_schema_required() -> None:
    schema = mcp_server.tool_input_schema(EchoMcpTool.metadata.options)
    assert schema["type"] == "object"
    assert schema["required"] == ["target"]
    assert schema["properties"]["loud"]["type"] == "boolean"


def test_map_tool_names_uses_basename() -> None:
    registry = _registry((EchoMcpTool, "recon/echo"))
    mapping = mcp_server.map_tool_names(registry)
    assert set(mapping) == {"echo"}
    assert mapping["echo"] is EchoMcpTool


def test_map_tool_names_disambiguates_collisions() -> None:
    registry = _registry((OtherScanTool, "a/scan"), (ThirdScanTool, "b/scan"))
    mapping = mcp_server.map_tool_names(registry)
    # Both want the basename "scan": fall back to the path with '/' -> '_'.
    assert "scan" not in mapping
    assert set(mapping) == {"a_scan", "b_scan"}


def test_normalize_arguments_bool_and_numbers() -> None:
    options_def = EchoMcpTool.metadata.options
    normalized = mcp_server.normalize_arguments(
        {"target": "x", "loud": True, "mode": 3}, options_def
    )
    assert normalized == {"target": "x", "loud": "true", "mode": "3"}


def test_normalize_arguments_drops_null_and_blank_values() -> None:
    options_def = EchoMcpTool.metadata.options
    normalized = mcp_server.normalize_arguments(
        {"target": "x", "loud": None, "mode": "  "}, options_def
    )
    assert normalized == {"target": "x"}


def test_option_schema_bool_without_default_is_false() -> None:
    opt = OptionDefinition(name="loud", description="Shout", type="bool")
    schema = mcp_server.option_schema(opt)
    assert schema["default"] is False


def test_execute_tool_success_and_defaults() -> None:
    payload = mcp_server.execute_tool(EchoMcpTool, {"target": "hi"})
    assert payload["success"] is True
    assert payload["error"] is None
    # default applied
    assert "mode=fast" in payload["data"]["result"]


def test_execute_tool_missing_required() -> None:
    payload = mcp_server.execute_tool(EchoMcpTool, {})
    assert payload["success"] is False
    assert "missing required option" in payload["error"]


def test_execute_tool_unknown_option() -> None:
    payload = mcp_server.execute_tool(EchoMcpTool, {"target": "x", "zzz": "1"})
    assert payload["success"] is False
    assert "unknown option" in payload["error"]


def test_execute_tool_bad_choice() -> None:
    payload = mcp_server.execute_tool(
        EchoMcpTool, {"target": "x", "mode": "warp"}
    )
    assert payload["success"] is False
    assert "choices" in payload["error"]


def test_execute_tool_bool_from_json_true() -> None:
    payload = mcp_server.execute_tool(EchoMcpTool, {"target": "x", "loud": True})
    assert payload["success"] is True
    assert "loud=true" in payload["data"]["result"]


def test_execute_tool_crash_is_contained() -> None:
    payload = mcp_server.execute_tool(BoomMcpTool, {})
    assert payload["success"] is False
    assert payload["error"] == "kaboom"


def test_execute_tool_returns_json_serializable() -> None:
    payload = mcp_server.execute_tool(EchoMcpTool, {"target": "x"})
    text = json.dumps(payload, default=str)
    assert json.loads(text)["success"] is True


def test_serialize_payload_truncates_result_and_stays_valid_json() -> None:
    payload = {
        "success": True,
        "data": {"result": "x" * (mcp_server.MAX_RESULT_CHARS + 1000)},
        "error": None,
    }
    text = mcp_server.serialize_payload(payload)

    assert len(text) <= mcp_server.MAX_RESULT_CHARS
    decoded = json.loads(text)
    assert decoded["success"] is True
    assert decoded["data"]["result"].endswith("... [truncated]")


def test_serialize_payload_huge_non_result_field_stays_valid_json() -> None:
    # No "result"/"output" string to shrink: the envelope must remain valid.
    payload = {
        "success": True,
        "data": {"items": ["y" * 1000] * (mcp_server.MAX_RESULT_CHARS // 100)},
        "error": None,
    }
    text = mcp_server.serialize_payload(payload)

    assert len(text) <= mcp_server.MAX_RESULT_CHARS
    decoded = json.loads(text)
    assert decoded["truncated"] is True
    assert decoded["data"]["result"].endswith("... [truncated]")


def test_find_tools_matches_name_path_and_category() -> None:
    registry = _registry((EchoMcpTool, "recon/echo"), (BoomMcpTool, "recon/boom"))
    names = mcp_server.tool_paths_by_name(registry)
    payload = mcp_server.find_tools_payload(registry, names, {"query": "echo"})
    assert payload["success"] is True
    assert [item["name"] for item in payload["data"]["tools"]] == ["echo"]
    assert payload["data"]["tools"][0]["path"] == "recon/echo"

    by_category = mcp_server.find_tools_payload(
        registry, names, {"category": "testing", "limit": 1}
    )
    assert by_category["data"]["count"] == 1


def test_find_tools_empty_query_lists_catalog() -> None:
    registry = _registry((EchoMcpTool, "recon/echo"), (BoomMcpTool, "recon/boom"))
    names = mcp_server.tool_paths_by_name(registry)
    payload = mcp_server.find_tools_payload(registry, names, {"limit": 99})
    assert payload["data"]["count"] == 2
    assert payload["data"]["tools"][0]["tags"] == []


def test_tool_help_returns_full_option_docs() -> None:
    registry = _registry((EchoMcpTool, "recon/echo"))
    names = mcp_server.tool_paths_by_name(registry)
    payload = mcp_server.tool_help_payload(registry, names, {"tool": "echo"})
    assert payload["success"] is True
    data = payload["data"]
    assert data["path"] == "recon/echo"
    assert data["description"] == "Echo the target back"
    assert data["options"][0]["name"] == "target"
    assert data["options"][0]["required"] is True
    assert data["options"][1]["default"] == "fast"


def test_tool_help_unknown_tool_is_contained() -> None:
    registry = _registry((EchoMcpTool, "recon/echo"))
    payload = mcp_server.tool_help_payload(registry, {}, {"tool": "nope"})
    assert payload["success"] is False
    assert "find_tools" in payload["error"]


def test_policy_filters_denied_and_dangerous_tools() -> None:
    from sharkit.config.policy import ToolPolicy

    class DangerousTool(Tool):
        metadata = ToolMetadata(
            name="danger",
            description="Dangerous tool",
            category="testing",
            author="test",
            version="0.0.1",
            safety="dangerous",
        )

        def get_options(self) -> dict[str, OptionDefinition]:
            return {}

        def execute(self, context: ExecutionContext) -> Result:
            return Result(success=True, data={"result": "boom"})

    registry = _registry(
        (EchoMcpTool, "recon/echo"),
        (BoomMcpTool, "recon/boom"),
        (DangerousTool, "recon/danger"),
    )
    policy = ToolPolicy(denied=frozenset({"echo"}), max_safety="moderate")
    # Mirror build_server's filtering so we can assert the visible surface.
    names = mcp_server.tool_paths_by_name(registry)
    tools = mcp_server.map_tool_names(registry)
    visible = {
        n: p
        for n, p in names.items()
        if policy.allows(tools[n].metadata.safety, n, p, tools[n].metadata.name)
    }

    payload = mcp_server.find_tools_payload(registry, visible, {"query": ""})
    found = {item["name"] for item in payload["data"]["tools"]}
    assert "echo" not in found        # denied by name
    assert "danger" not in found      # blocked by max_safety
    assert "boom" in found

    hidden = mcp_server.tool_help_payload(registry, visible, {"tool": "echo"})
    assert hidden["success"] is False


def test_build_server_lists_tools() -> None:
    pytest.importorskip("mcp")
    registry = _registry((EchoMcpTool, "recon/echo"), (BoomMcpTool, "recon/boom"))
    mcp_server.build_server(registry)  # must not raise


def test_real_registry_exposes_unique_short_names() -> None:
    from sharkit.tools.loader import build_registry

    registry = build_registry()
    mapping = mcp_server.map_tool_names(registry)

    # One MCP name per tool, all of them friendly short names.
    assert len(mapping) == len(registry.get_all_tools())
    assert "ip_info" in mapping
    assert "dns_lookup" in mapping
    # scraperx was removed (its PyPI wheel ships no binary).
    assert "scraperx" not in mapping


def test_instructions_mention_json_shape() -> None:
    assert "success" in mcp_server._INSTRUCTIONS
    assert "data" in mcp_server._INSTRUCTIONS
