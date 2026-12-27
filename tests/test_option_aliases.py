"""Offline tests for CLI and MCP canonical option aliases."""

from __future__ import annotations

from pathlib import Path

import pytest

from sharkit import cli
from sharkit.tools._aliases import canonical_option, canonicalize_options
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"

_ALIAS_CASES: list[tuple[str, str, str, str]] = [
    ("ssl_check", "--domain", "host", "example.com"),
    ("dns_lookup", "--host", "domain", "example.com"),
    ("socialscan", "--username", "query", "alice"),
    ("github_lookup", "--query", "username", "alice"),
    ("whois_lookup", "--target", "query", "example.com"),
]

_STUB_TOOL = """
from sharkit.tools.base import OptionDefinition, Result, Tool, ToolMetadata


class StubTool(Tool):
    metadata = ToolMetadata(
        name="blackbird",
        description="Stub tool with a single host option",
        category="testing",
        author="test",
        version="0",
        options={"host": OptionDefinition(name="host", description="Target", required=True)},
    )

    def __init__(self):
        self._options = dict(self.metadata.options)

    def get_options(self):
        return self._options

    def execute(self, context):
        return Result(success=True, data={"result": context.options.get("host", "")})
"""


def _declared_options(tool_name: str) -> dict[str, object]:
    loaded = load_tool(TOOLS_DIR, tool_name)
    assert loaded is not None
    tool_class, _ = loaded
    return tool_class().get_options()


@pytest.mark.parametrize(("tool_name", "alias", "canonical", "value"), _ALIAS_CASES)
def test_cli_resolves_alias_for_tool_declaring_only_the_canonical_name(
    tool_name: str, alias: str, canonical: str, value: str
) -> None:
    options_def = _declared_options(tool_name)

    options, help_requested, error = cli._parse_args([alias, value], options_def)
    assert error is None
    assert help_requested is False
    assert options == {canonical: value}

    options, help_requested, error = cli._parse_args([f"{alias}={value}"], options_def)
    assert error is None
    assert help_requested is False
    assert options == {canonical: value}


def test_declared_name_wins_over_alias_in_cli_and_canonicalizer() -> None:
    options_def = _declared_options("ssl_check")
    assert set(options_def) == {"host", "port"}  # no declared "domain"

    options, _, error = cli._parse_args(["--host", "a", "--domain", "b"], options_def)
    assert error is None
    assert options == {"host": "a"}

    assert canonicalize_options({"host": "a", "domain": "b"}, options_def) == {"host": "a"}


def test_unknown_flag_still_errors() -> None:
    options_def = _declared_options("ssl_check")

    _, _, error = cli._parse_args(["--banana", "x"], options_def)
    assert error == "Unknown option: --banana"

    _, _, error = cli._parse_args(["--banana=x"], options_def)
    assert error == "Unknown option: --banana"


def test_canonical_option_rejects_unknown_and_ambiguous_aliases() -> None:
    options_def = {
        "host": object(),
        "domain": object(),
    }
    assert canonical_option("host", options_def) == "host"
    assert canonical_option("target", options_def) is None  # host + domain match
    assert canonical_option("banana", options_def) is None  # not an alias

    assert canonicalize_options({"target": "x"}, options_def) == {"target": "x"}
    assert canonicalize_options({"banana": "x"}, options_def) == {"banana": "x"}


def test_canonicalize_options_keeps_unrelated_values() -> None:
    options_def = {"query": object()}
    assert canonicalize_options({"username": "alice", "verbose": "true"}, options_def) == {
        "query": "alice",
        "verbose": "true",
    }


def test_run_passes_resolved_alias_to_tool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    (tools_dir / "blackbird.py").write_text(_STUB_TOOL, encoding="utf-8")
    seen: list[dict[str, str]] = []

    def fake_execute(
        tool_class: type[object],
        path: str,
        options: dict[str, str],
        json_mode: bool,
        clean_mode: bool = False,
    ) -> int:
        seen.append(dict(options))
        return cli.EXIT_OK

    monkeypatch.setattr(cli, "_execute", fake_execute)

    code = cli.run(["blackbird", "--domain", "example.com"], tools_dir=tools_dir)

    assert code == cli.EXIT_OK
    assert seen == [{"host": "example.com"}]
