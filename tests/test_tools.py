from dataclasses import replace
from pathlib import Path

import pytest

from sharkit.exceptions import ToolError
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    parse_bool,
    validate_options,
)
from sharkit.tools.registry import ToolRegistry


class MockTool(Tool):
    metadata = ToolMetadata(
        name="mock",
        description="Mock tool for testing",
        category="testing",
        author="Test",
        version="0.1.0",
        safety="safe",
    )

    def __init__(self):
        self._options = {
            "target": OptionDefinition(
                name="target",
                description="Target to test",
                required=True,
                default=None,
                value=None,
            )
        }

    def get_metadata(self):
        return self.metadata

    def get_options(self):
        return self._options

    def set_option(self, key, value):
        if key not in self._options:
            raise ValueError(f'Option "{key}" not found.')
        self._options[key] = replace(self._options[key], value=value)

    def execute(self, context):
        return Result(success=True, data={"target": self._options["target"].value}, error=None)


def test_tool_metadata():
    tool = MockTool()
    metadata = tool.get_metadata()
    assert metadata.name == "mock"
    assert metadata.category == "testing"
    assert metadata.safety == "safe"


def test_tool_options():
    tool = MockTool()
    options = tool.get_options()
    assert "target" in options
    assert options["target"].required is True


def test_tool_set_option():
    tool = MockTool()
    tool.set_option("target", "localhost")
    assert tool.get_options()["target"].value == "localhost"


def test_tool_set_invalid_option():
    tool = MockTool()
    with pytest.raises(ValueError):
        tool.set_option("nonexistent", "value")


def test_tool_execute():
    tool = MockTool()
    tool.set_option("target", "localhost")
    context = ExecutionContext(
        tool_name="mock",
        options={"target": "localhost"},
        config_dir=Path("/tmp"),
    )
    result = tool.execute(context)
    assert result.success is True
    assert result.data["target"] == "localhost"


@pytest.mark.parametrize("value", [None, "", "   ", "false", "no", "0", "off"])
def test_parse_bool_treats_unset_and_false_as_false(value):
    assert parse_bool(value) is False


@pytest.mark.parametrize("value", ["true", "yes", "1", "on", "enabled"])
def test_parse_bool_true_spellings(value):
    assert parse_bool(value) is True


def test_parse_bool_rejects_garbage():
    with pytest.raises(ValueError):
        parse_bool("maybe")


def test_validate_options_accepts_blank_bool_but_rejects_blank_required():
    options_def = {
        "username": OptionDefinition(name="username", description="User", required=True),
        "json": OptionDefinition(
            name="json", description="JSON", required=False, type="bool", default="false"
        ),
    }

    assert validate_options({"username": "alice", "json": ""}, options_def) == []
    assert "missing required option: username" in validate_options(
        {"username": "  ", "json": ""}, options_def
    )


def test_set_option_normalizes_and_rejects_bool_values():
    class BoolTool(Tool):
        metadata = ToolMetadata(
            name="booltool",
            description="Bool option",
            category="testing",
            author="test",
            version="0.1.0",
        )

        def __init__(self):
            self._options = {
                "loud": OptionDefinition(
                    name="loud", description="Shout", type="bool", default="false"
                )
            }

        def get_options(self):
            return self._options

        def execute(self, context):
            return Result(success=True)

    tool = BoolTool()
    tool.set_option("loud", "YES")
    assert tool.get_options()["loud"].value == "true"
    tool.set_option("loud", "")
    assert tool.get_options()["loud"].value == "false"
    tool.set_option("loud", None)
    assert tool.get_options()["loud"].value is None
    with pytest.raises(ToolError):
        tool.set_option("loud", "maybe")


def test_all_bool_options_declare_a_default():
    from sharkit.tools.loader import build_registry

    for path, tool_class in build_registry().get_all_tools().items():
        for name, opt in tool_class().get_options().items():
            if opt.type == "bool":
                assert opt.default is not None, f"{path}: bool option {name} has no default"


def test_registry_register_and_get():
    registry = ToolRegistry()
    registry.register_tool(MockTool)
    tool_class = registry.get_tool("mock")
    assert tool_class is not None
    assert tool_class.metadata.name == "mock"


def test_registry_get_nonexistent():
    registry = ToolRegistry()
    assert registry.get_tool("nonexistent") is None


def test_registry_list_tools():
    registry = ToolRegistry()
    registry.register_tool(MockTool)
    tools = registry.list_tools()
    assert len(tools) == 1
    assert tools[0].name == "mock"


def test_registry_search():
    registry = ToolRegistry()
    registry.register_tool(MockTool)
    results = registry.search_tools("mock")
    assert len(results) == 1
    results = registry.search_tools("nonexistent")
    assert len(results) == 0


def test_tool_categories_mirror_their_path():
    # Regression: categories used to drift from the file layout (bare "recon",
    # "osint.humint.*" under osint/recon/..., "dns" vs "domains"). The category
    # is now derived from the path so it can never diverge again.
    from sharkit.tools.loader import build_registry

    registry = build_registry()
    tools = registry.get_all_tools()
    assert tools, "registry should discover the bundled tools"

    for path, tool_class in tools.items():
        expected = ".".join(path.split("/")[:-1])
        assert tool_class.metadata.category == expected, (
            f"{path}: category {tool_class.metadata.category!r} != {expected!r}"
        )
        # Every tool lives under a top-level domain: the three research
        # domains plus "system" for framework self-management (tool_install).
        assert expected.split(".")[0] in ("osint", "humint", "geoint", "system"), path


def test_load_tool_fast_path_by_name_path_and_separator():
    from sharkit.tools.loader import default_tools_dir, load_tool

    tools_dir = default_tools_dir()

    by_name = load_tool(tools_dir, "ip_info")
    assert by_name is not None
    assert by_name[1] == "osint/recon/network/ip_info"

    by_path = load_tool(tools_dir, "osint/recon/network/ip_info")
    assert by_path is not None
    assert by_path[1] == "osint/recon/network/ip_info"

    # Dash/underscore-insensitive, like the interactive "use" command.
    by_dash = load_tool(tools_dir, "ip-info")
    assert by_dash is not None
    assert by_dash[1] == "osint/recon/network/ip_info"


def test_load_tool_fast_path_rejects_ambiguous_or_unknown_queries():
    from sharkit.tools.loader import default_tools_dir, load_tool

    tools_dir = default_tools_dir()

    # Substring queries need the full registry (several tools may match).
    assert load_tool(tools_dir, "ipinf") is None
    assert load_tool(tools_dir, "definitely_not_a_tool") is None


def test_load_tool_result_matches_full_discovery():
    from sharkit.tools.loader import build_registry, default_tools_dir, load_tool

    registry = build_registry()
    tools_dir = default_tools_dir()

    for query in ("ip_info", "osint/recon/network/ip_info", "ip-info", "base64"):
        fast = load_tool(tools_dir, query)
        if fast is None:
            continue
        fast_class, fast_path = fast
        full_class = registry.get_tool(fast_path)
        assert full_class is fast_class, query


def test_get_all_tools_is_cached_until_next_register():
    class CachedTool(Tool):
        metadata = ToolMetadata(
            name="cached",
            description="Cache probe",
            category="testing",
            author="test",
            version="0.1.0",
        )

        def get_options(self) -> dict[str, OptionDefinition]:
            return {}

        def execute(self, context: ExecutionContext) -> Result:
            return Result(success=True, data={})

    class CachedToolTwo(CachedTool):
        metadata = replace(CachedTool.metadata, name="cached_two")

    registry = ToolRegistry()
    registry.register_tool(CachedTool, "pkg/cached")

    first = registry.get_all_tools()
    assert registry.get_all_tools() is first  # served from cache

    registry.register_tool(CachedToolTwo, "pkg/cached_two")
    second = registry.get_all_tools()
    assert second is not first  # invalidated by register_tool
    assert "pkg/cached_two" in second


def test_bundled_descriptions_stay_one_line_and_short():
    from sharkit.tools.loader import build_registry

    for path, tool_class in build_registry().get_all_tools().items():
        description = tool_class.metadata.description
        assert description, path
        assert "\n" not in description, path
        assert len(description) <= 48, (path, len(description), description)

def test_all_bundled_tools_have_examples_and_tags():
    from sharkit.tools.loader import build_registry

    for path, tool_class in build_registry().get_all_tools().items():
        meta = tool_class.metadata
        assert meta.examples, f"{path}: missing examples"
        assert meta.tags, f"{path}: missing tags"
        assert 1 <= len(meta.examples) <= 2, f"{path}: bad examples count"
        for ex in meta.examples:
            assert ex.startswith("sharkit run "), f"{path}: bad example: {ex!r}"
            assert len(ex) <= 110, f"{path}: example too long ({len(ex)}): {ex!r}"
        assert 2 <= len(meta.tags) <= 5, f"{path}: bad tags count: {meta.tags!r}"
        assert len(meta.tags) == len(set(meta.tags)), f"{path}: duplicate tags: {meta.tags!r}"
        assert all(t == t.strip() and t == t.lower() for t in meta.tags), (
            f"{path}: tags must be lowercase/trimmed: {meta.tags!r}"
        )
        assert len(meta.description) <= 48, f"{path}: description too long"


def test_cli_tool_help_prints_examples_section(capsys):
    from sharkit import cli
    from sharkit.tools.loader import default_tools_dir

    code = cli.run(["ip_info", "--help"], tools_dir=default_tools_dir())
    out = capsys.readouterr().out
    assert code == cli.EXIT_OK
    assert "Examples:" in out
    assert "sharkit run ip_info" in out
