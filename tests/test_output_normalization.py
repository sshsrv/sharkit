"""Offline tests for shared external-output noise filtering and ``--clean``."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sharkit import cli
from sharkit.mcp.server import normalize_arguments
from sharkit.tools._output import (
    add_clean_result,
    clean_external_text,
    cleaned_lines,
    count_findings,
    is_noise_line,
)
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    validate_options,
)

FINDINGS: list[str] = [
    "[+] alice - https://github.com/alice",
    "✔️ alice@github.com",
    "⭕ snapchat: alice",
    "uid: 217779239",
    "[x] github.com: alice",
]

RAW = "\n".join(
    [
        "",
        "██████╗  ██████╗  ███████╗",
        "DB auto-update complete",
        "Checking for updates...",
        "Donate on Patreon: https://patreon.com/soxoj",
        "missing credentials for GitLab",
        "",
        FINDINGS[0],
        "",
        "",
        FINDINGS[1],
        FINDINGS[2],
        "",
        FINDINGS[3],
        FINDINGS[4],
        "",
        "Traceback (most recent call last):",
        '  File "/usr/lib/python3/site-packages/bs4/__init__.py", line 42, in __init__',
        "XMLParsedAsHTMLWarning: looks like you are parsing XML with an HTML parser",
        "  warnings.warn(",
        "    soup = BeautifulSoup(markup, 'html.parser')",
        "  lang = BeautifulSoup(...)",
        "    from bs4 import BeautifulSoup",
        "  warnings.filterwarnings('ignore')",
        "  Assuming this really is an XML document",
        "  If you want or need to use an HTML parser",
        "  To parse this document as XML",
        "  For more information see the documentation",
        "[*] Searching Crtsh.",
        "",
    ]
)

CLEAN = "\n".join(
    [
        FINDINGS[0],
        "",
        FINDINGS[1],
        FINDINGS[2],
        "",
        FINDINGS[3],
        FINDINGS[4],
    ]
)

_BLACKBIRD_STUB = """
from sharkit.tools.base import OptionDefinition, Result, Tool, ToolMetadata


class BlackbirdTool(Tool):
    metadata = ToolMetadata(
        name="blackbird",
        description="Stub tool for flag parsing tests",
        category="testing",
        author="test",
        version="0",
        options={
            "type": OptionDefinition(name="type", description="Type", required=True),
            "query": OptionDefinition(name="query", description="Query", required=True),
        },
    )

    def __init__(self):
        self._options = dict(self.metadata.options)

    def get_options(self):
        return self._options

    def execute(self, context):
        return Result(success=True, data={"result": context.options.get("query", "")})
"""


@pytest.fixture(autouse=True)
def _isolated_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # cli._execute() creates the config dir; keep it inside the test sandbox.
    monkeypatch.setattr(cli, "get_config_dir", lambda: tmp_path / "xdg")


class CleanResultTool(Tool):
    """Tool whose captured payload carries both the raw and cleaned text."""

    metadata = ToolMetadata(
        name="noisy",
        description="Noisy external tool",
        category="testing",
        author="test",
        version="0",
    )

    def get_options(self) -> dict[str, OptionDefinition]:
        return {}

    def execute(self, context: ExecutionContext) -> Result:
        return Result(
            success=True,
            data={"result": RAW, "clean_result": CLEAN, "findings": 4},
        )


@pytest.mark.parametrize(
    "line",
    [
        "██████╗  ██████╗  ███████╗",
        "DB auto-update complete",
        "Checking for updates...",
        "Donate on Patreon: https://patreon.com/soxoj",
        "missing credentials for GitLab",
        "Traceback (most recent call last):",
        '  File "/usr/lib/site-packages/bs4/__init__.py", line 42',
        "XMLParsedAsHTMLWarning: looks like you are parsing XML with an HTML parser",
        "  warnings.warn(",
        "    soup = BeautifulSoup(markup, 'html.parser')",
        "  lang = BeautifulSoup(...)",
        "    from bs4 import BeautifulSoup",
        "  warnings.filterwarnings('ignore')",
        "  Assuming this really is an XML document",
        "  If you want or need to use an HTML parser",
        "  To parse this document as XML",
        "  For more information see the documentation",
        "[*] Searching Crtsh.",
    ],
)
def test_is_noise_line_flags_boilerplate(line: str) -> None:
    assert is_noise_line(line) is True


@pytest.mark.parametrize("line", FINDINGS)
def test_is_noise_line_keeps_real_findings(line: str) -> None:
    assert is_noise_line(line) is False


def test_clean_external_text_removes_noise_and_keeps_findings() -> None:
    cleaned = clean_external_text(RAW)
    assert cleaned == CLEAN
    for marker in (
        "██████",
        "DB auto-update",
        "Checking for updates",
        "Donate on Patreon",
        "missing credentials",
        "Traceback",
        "site-packages/",
        "XMLParsedAsHTMLWarning",
        "BeautifulSoup",
    ):
        assert marker not in cleaned
    for finding in FINDINGS:
        assert finding in cleaned


def test_clean_external_text_collapses_blank_runs_without_corruption() -> None:
    assert clean_external_text("first\n\n\n\nsecond\n\n") == "first\n\nsecond"
    assert clean_external_text("\n\n[+] keep  spaces  \n\n") == "[+] keep  spaces"


def test_clean_external_text_strips_ansi_but_keeps_the_finding() -> None:
    text = "\x1b[31m[+] alice\x1b[0m\n\x1b[32mDonate on Patreon\x1b[0m"
    assert clean_external_text(text) == "[+] alice"


def test_cleaned_lines_filters_a_stream() -> None:
    lines = ["DB auto-update", "[+] alice", "", "Donate on Patreon", "[x] github.com"]
    assert list(cleaned_lines(lines)) == ["[+] alice", "[x] github.com"]


def test_count_findings_counts_prefixes_and_urls_once_per_line() -> None:
    assert count_findings(CLEAN) == 4  # all findings except the bare "uid:" line
    assert count_findings(clean_external_text("")) == 0


def test_add_clean_result_preserves_raw_bytes_and_adds_fields() -> None:
    raw = "Donate on Patreon\n[+] alice\n\n\nuid: 217779239\n"
    data: dict[str, object] = {"result": raw, "exit_code": 0}

    returned = add_clean_result(data)

    assert returned is data
    assert data["result"] is raw
    assert data["result"] == raw
    assert data["clean_result"] == clean_external_text(raw)
    assert data["findings"] == 1
    assert data["exit_code"] == 0


def test_add_clean_result_ignores_non_text_results() -> None:
    assert add_clean_result({"result": 42}) == {"result": 42}


def test_execute_json_with_clean_swaps_in_the_filtered_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = cli._execute(CleanResultTool, "tools/noisy", {}, json_mode=True, clean_mode=True)

    assert code == cli.EXIT_OK
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["success"] is True
    assert payload["data"]["result"] == CLEAN
    assert "██████" not in out
    assert "DB auto-update" not in out
    assert "site-packages/" not in out
    assert "[+] alice" in out


def test_execute_json_without_clean_keeps_the_raw_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = cli._execute(CleanResultTool, "tools/noisy", {}, json_mode=True, clean_mode=False)

    assert code == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["data"]["result"] == RAW
    assert payload["data"]["clean_result"] == CLEAN


def test_execute_text_without_clean_renders_the_raw_banner(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = cli._execute(CleanResultTool, "tools/noisy", {}, json_mode=False, clean_mode=False)

    assert code == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "DB auto-update" in out
    assert "site-packages/" in out
    assert "[+] alice" in out


def test_parse_args_handles_flags_used_with_clean() -> None:
    options_def = {
        "type": OptionDefinition(name="type", description="Type", required=True),
        "query": OptionDefinition(name="query", description="Query", required=True),
    }
    options, help_requested, error = cli._parse_args(
        ["--type", "username", "--query", "alice", "--json"], options_def
    )
    assert error is None
    assert help_requested is False
    assert options == {"type": "username", "query": "alice"}


def test_run_strips_clean_before_parsing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    (tools_dir / "blackbird.py").write_text(_BLACKBIRD_STUB, encoding="utf-8")
    seen: list[tuple[dict[str, str], bool, bool]] = []

    def fake_execute(
        tool_class: type[Tool],
        path: str,
        options: dict[str, str],
        json_mode: bool,
        clean_mode: bool = False,
    ) -> int:
        seen.append((dict(options), json_mode, clean_mode))
        return cli.EXIT_OK

    monkeypatch.setattr(cli, "_execute", fake_execute)

    code = cli.run(
        ["blackbird", "--type", "username", "--query", "alice", "--clean", "--json"],
        tools_dir=tools_dir,
    )

    assert code == cli.EXIT_OK
    assert seen == [({"type": "username", "query": "alice"}, True, True)]


def test_mcp_normalize_arguments_resolves_host_to_declared_domain() -> None:
    options_def = {"domain": OptionDefinition(name="domain", description="Target", required=True)}
    assert normalize_arguments({"host": "example.com"}, options_def) == {"domain": "example.com"}


def test_mcp_normalize_arguments_leaves_ambiguous_alias_for_validation() -> None:
    options_def = {
        "host": OptionDefinition(name="host", description="Host", required=True),
        "domain": OptionDefinition(name="domain", description="Domain", required=True),
    }
    normalized = normalize_arguments({"target": "example.com"}, options_def)

    assert normalized == {"target": "example.com"}
    errors = validate_options(normalized, options_def)
    assert any("unknown option" in error and "target" in error for error in errors)
