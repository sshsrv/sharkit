"""Regression tests for external CLI flags that changed upstream."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"


def _run(stem: str, monkeypatch: pytest.MonkeyPatch, **options: str) -> list[str]:
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None
    tool_class, path = loaded
    module = sys.modules[f"sharkit._dynamic.{Path(stem).name}"]
    fake_root = Path("/tmp/sharkit-external-compat")
    for rel in ("venv/bin/sherlock", "venv/bin/maigret", "bin/phoneinfoga"):
        binary = fake_root / rel
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.touch(exist_ok=True)

    class FakeManager:
        def is_installed(self, name: str) -> bool:
            return True

        def install_path(self, name: str) -> Path:
            return fake_root

    calls: list[list[str]] = []

    def fake_external(**kwargs: Any) -> Result:
        calls.append(kwargs["cmd"])
        return Result(success=True, data={"result": "ok"})

    from sharkit.tools import manager as manager_module

    monkeypatch.setattr(manager_module, "ToolManager", FakeManager)
    monkeypatch.setattr(module, "run_external_tool", fake_external)

    context = ExecutionContext(tool_name=path, options=options, config_dir=Path("/tmp"))
    result = tool_class().execute(context)
    assert result.success, result.error
    assert len(calls) == 1
    return calls[0]


def test_sherlock_json_loads_sites_data(monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = _run(
        "osint/recon/usernames/sherlock",
        monkeypatch,
        username="alice",
        sites_json="sites.json",
    )
    assert cmd[1:] == ["alice", "--json", "sites.json"]
    assert "--json" not in _run("osint/recon/usernames/sherlock", monkeypatch, username="alice")


def test_maigret_output_and_json_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = _run(
        "osint/recon/usernames/maigret",
        monkeypatch,
        username="alice",
        output="/tmp/report",
        json="true",
    )
    assert "--folderoutput" in cmd
    assert "/tmp/report" in cmd
    assert "--output" not in cmd
    assert cmd[cmd.index("--json") + 1] == "simple"


def test_phoneinfoga_basic_disables_network_scanners(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    basic = _run(
        "osint/recon/phones/phoneinfoga",
        monkeypatch,
        number="+14155552671",
        scan="basic",
    )
    assert basic[1:4] == ["scan", "-n", "+14155552671"]
    assert basic.count("-D") == 4
    assert "-s" not in basic

    all_scanners = _run(
        "osint/recon/phones/phoneinfoga",
        monkeypatch,
        number="+14155552671",
        scan="all",
    )
    assert "-D" not in all_scanners
