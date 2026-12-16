"""Regression tests for external CLI flags and wrapper pivots."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"


def _execute(
    stem: str, monkeypatch: pytest.MonkeyPatch, **options: str
) -> tuple[Result, list[list[str]]]:
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None
    tool_class, path = loaded
    module = sys.modules[f"sharkit._dynamic.{Path(stem).name}"]
    fake_root = Path("/tmp/sharkit-external-compat")
    binaries = (
        "venv/bin/sherlock",
        "venv/bin/maigret",
        "venv/bin/phoneinfoga",
        "bin/phoneinfoga",
        "venv/bin/mailaccess",
        "venv/bin/scweet",
        "venv/bin/socid_extractor",
    )
    for rel in binaries:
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
    return tool_class().execute(context), calls


def _run(stem: str, monkeypatch: pytest.MonkeyPatch, **options: str) -> list[str]:
    result, calls = _execute(stem, monkeypatch, **options)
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


def test_mailaccess_username_and_find_email_pivots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stem = "osint/recon/emails/mailaccess"
    by_username = _run(stem, monkeypatch, username="alice")
    assert by_username[1:] == ["investigate", "--username", "alice"]

    by_name = _run(
        stem,
        monkeypatch,
        mode="find-email",
        name="Jane Doe",
        domain="example.com",
    )
    assert by_name[1:] == [
        "find-email",
        "--name",
        "Jane Doe",
        "--domain",
        "example.com",
    ]


def test_mailaccess_investigate_and_harvest_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stem = "osint/recon/emails/mailaccess"
    investigate = _run(
        stem,
        monkeypatch,
        email="user@example.com",
        modules="social_links,email_discovery",
        format="json",
    )
    assert investigate[1:3] == ["investigate", "user@example.com"]
    assert investigate[investigate.index("--modules") + 1] == (
        "social_links,email_discovery"
    )
    assert investigate[investigate.index("--format") + 1] == "json"

    harvested = _run(stem, monkeypatch, email="user@example.com", mode="harvest")
    assert harvested[1:] == ["harvest-emails", "--domain", "example.com"]


def test_mailaccess_requires_a_target(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/emails/mailaccess"
    missing, _ = _execute(stem, monkeypatch)
    assert not missing.success
    assert "email" in str(missing.error)

    both, _ = _execute(stem, monkeypatch, email="a@b.com", username="alice")
    assert not both.success
    assert "not both" in str(both.error)

    no_domain, _ = _execute(stem, monkeypatch, mode="find-email", name="Jane Doe")
    assert not no_domain.success
    assert "domain" in str(no_domain.error)


def test_scweet_user_subcommands(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/gather/scweet"
    assert _run(stem, monkeypatch, query="example")[1:] == [
        "search",
        "example",
        "--limit",
        "100",
    ]
    assert _run(stem, monkeypatch, action="user-info", query="alice,bob")[1:] == [
        "user-info",
        "alice",
        "bob",
    ]
    assert _run(stem, monkeypatch, action="followers", query="alice", limit="5")[1:] == [
        "followers",
        "alice",
        "--limit",
        "5",
    ]
    assert _run(
        stem, monkeypatch, action="search-users", query="Jane Doe", pretty="true"
    )[1:] == ["search-users", "Jane Doe", "--limit", "100", "--pretty"]


def test_scweet_auth_token_precedes_subcommand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cmd = _run(
        "osint/gather/scweet",
        monkeypatch,
        query="alice",
        action="user-info",
        auth_token="secret",
    )
    assert cmd[1:5] == ["--auth-token", "secret", "user-info", "alice"]


def test_socid_extractor_file_and_cookies(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/socid_extractor"
    cmd = _run(
        stem,
        monkeypatch,
        file="/tmp/page.html",
        cookies="a=b; c=d",
        cookie_jar="/tmp/cookies.txt",
        json="true",
    )
    assert cmd[1:] == [
        "--file",
        "/tmp/page.html",
        "--cookies",
        "a=b; c=d",
        "--cookie-jar",
        "/tmp/cookies.txt",
        "--json",
    ]

    both, _ = _execute(
        stem, monkeypatch, url="https://example.com", file="/tmp/page.html"
    )
    assert not both.success
    assert "not both" in str(both.error)

    missing, _ = _execute(stem, monkeypatch)
    assert not missing.success
    assert "required" in str(missing.error)


def test_maigret_enrich_and_tags(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/maigret"
    assert "--enrich" not in _run(stem, monkeypatch, username="alice")
    cmd = _run(
        stem,
        monkeypatch,
        username="alice",
        enrich="true",
        tags="social,forum",
    )
    assert "--enrich" in cmd
    assert cmd[cmd.index("--tags") + 1] == "social,forum"
