"""Top-level CLI behaviour: global flags and subcommand dispatch.

``app.main`` reads ``sys.argv`` and would otherwise fall through to the
interactive REPL, so every test here guards against that.
"""

import re
import sys

from sharkit import app


def _no_repl() -> int:
    raise AssertionError("the REPL must not start for one-shot invocations")


def _main(monkeypatch, capsys, *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "argv", ["sharkit", *argv])
    monkeypatch.setattr(app, "_start_repl", _no_repl)
    code = app.main()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_version_flag(monkeypatch, capsys) -> None:
    code, out, _ = _main(monkeypatch, capsys, "--version")
    assert code == 0
    assert re.fullmatch(r"sharkit \d+\.\d+\.\d+\S*\n", out)


def test_version_short_flag(monkeypatch, capsys) -> None:
    code, out, _ = _main(monkeypatch, capsys, "-v")
    assert code == 0
    assert out.startswith("sharkit ")


def test_help_flag_prints_usage(monkeypatch, capsys) -> None:
    code, out, _ = _main(monkeypatch, capsys, "--help")
    assert code == 0
    assert "Usage: sharkit <command>" in out
    assert "run <tool>" in out
    assert "mcp" in out
    # Completion is documented at the top level too.
    assert "--completions fish" in out


def test_help_short_flag(monkeypatch, capsys) -> None:
    code, out, _ = _main(monkeypatch, capsys, "-h")
    assert code == 0
    assert "Usage: sharkit" in out


def test_run_subcommand_dispatches(monkeypatch, capsys) -> None:
    code, out, err = _main(monkeypatch, capsys, "run", "--complete", "ip")
    assert code == 0
    assert "ip_info" in out.split()
    assert err == ""


def test_run_subcommand_unknown_tool_is_usage_error(monkeypatch, capsys) -> None:
    code, _, err = _main(monkeypatch, capsys, "run", "definitely_not_a_tool")
    assert code == 2
    assert "unknown tool" in err


def test_mcp_subcommand_rejects_options(monkeypatch, capsys) -> None:
    code, _, err = _main(monkeypatch, capsys, "mcp", "--bogus")
    assert code == 2
    assert "takes no options" in err


def test_no_arguments_falls_through_to_repl(monkeypatch, capsys) -> None:
    started: list[bool] = []

    def fake_repl() -> int:
        started.append(True)
        return 0

    monkeypatch.setattr(sys, "argv", ["sharkit"])
    monkeypatch.setattr(app, "_start_repl", fake_repl)
    assert app.main() == 0
    assert started == [True]


def test_unknown_argument_falls_through_to_repl(monkeypatch, capsys) -> None:
    started: list[bool] = []

    def fake_repl() -> int:
        started.append(True)
        return 0

    monkeypatch.setattr(sys, "argv", ["sharkit", "some_typo"])
    monkeypatch.setattr(app, "_start_repl", fake_repl)
    assert app.main() == 0
    assert started == [True]
