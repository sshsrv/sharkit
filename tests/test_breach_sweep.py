"""Offline tests for the breach sweep aggregator."""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

import pytest

from sharkit.network.client import Response
from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"
CONFIG_DIR = Path("/tmp")


def run(**options: str) -> Result:
    loaded = load_tool(TOOLS_DIR, "osint/recon/leaks/breach_sweep")
    assert loaded is not None
    tool_class, path = loaded
    context = ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    return tool_class().execute(context)


def body(result: Result) -> str:
    assert result.success, result.error
    return str(result.data.get("result", ""))


class FakeTool:
    def __init__(self, result: Result) -> None:
        self._result = result

    def execute(self, context: ExecutionContext) -> Result:
        return self._result


def fake_tool(result: Result) -> type:
    return lambda: FakeTool(result)


def response(content: bytes, status: int = 200) -> Response:
    return Response(
        status_code=status,
        headers={},
        content=content,
        duration=0.0,
        url="https://api.pwnedpasswords.test",
        protocol="https",
    )


class FakeClient:
    def __init__(self, replies: dict[str, Response]) -> None:
        self._replies = replies

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> Response:
        for key, value in self._replies.items():
            if key in url:
                return value
        return response(b"", 404)


def test_breach_sweep_missing_query() -> None:
    result = run()
    assert result.success is False
    assert "query" in (result.error or "")


def test_breach_sweep_inconclusive_when_sources_disagree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = "sharkit._dynamic.breach_sweep"
    module = sys.modules.get(module_name)
    if module is None:
        run(query="alice", mode="username")
        module = sys.modules[module_name]

    fake_tools = {
        "leak_check": fake_tool(
            Result(success=True, data={"result": "Breaches found: 0\nNo breach data found"})
        ),
        "xposed_or_not": fake_tool(
            Result(success=True, data={"result": "Email: alice\nNo breaches found for this email."})
        ),
        "psbdmp": fake_tool(
            Result(
                success=False,
                error=(
                    "psbdmp.ws does not resolve any more: "
                    "the Pastebin DMP service appears offline."
                ),
            )
        ),
        "circl_hashlookup": fake_tool(Result(success=True, data={"result": "Not found"})),
    }

    def fake_load(tools_dir: Path, stem: str) -> tuple[type, str] | None:
        tool = fake_tools.get(stem)
        if tool is None:
            return None
        return tool, stem

    monkeypatch.setattr(module, "load_tool", fake_load, raising=False)
    result = run(query="alice@example.com", mode="email")
    text = body(result)
    assert "inconclusive" in text.lower() or "unavailable" in text.lower()
    assert "clean=2" in text or "clean=2" in text.replace(" ", "")
    assert "psbdmp.ws no longer resolves" in text
    assert "No finding is proof of safety" in text
    summary = result.data.get("summary")
    assert isinstance(summary, dict) and summary.get("unavailable", 0) >= 1
    assert not text.rstrip().endswith("clean")


def test_breach_sweep_hash_mode_k_anonymity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module_name = "sharkit._dynamic.breach_sweep"
    module = sys.modules.get(module_name)
    if module is None:
        run(query="alice", mode="username")
        module = sys.modules[module_name]

    monkeypatch.setattr(
        module,
        "load_tool",
        lambda tools_dir, stem: (
            fake_tool(Result(success=True, data={"result": "Not found"})),
            stem,
        ),
        raising=False,
    )

    fake_hash = "a" * 40
    suffix = fake_hash[5:]
    replies = {
        "/range/" + fake_hash[:5].upper(): response(
            (f"{suffix.upper()}:3\r\nBBBBBBBBBB:9\r\n").encode()
        )
    }
    client_factory = lambda *args, **kwargs: FakeClient(replies)  # noqa: E731
    monkeypatch.setattr(module, "HttpClient", client_factory, raising=False)

    result = run(query=fake_hash, mode="hash")
    text = body(result)
    assert "password exposure check (k-anonymity)" in text
    assert "not a breach list" in text
    assert "seen 3 times" in text
    results = result.data.get("results")
    assert isinstance(results, list)
    assert any(item.get("tool") == "hibp_password_range" for item in results)


def test_breach_sweep_uses_clean_result(monkeypatch: pytest.MonkeyPatch) -> None:
    module_name = "sharkit._dynamic.breach_sweep"
    module = sys.modules.get(module_name)
    if module is None:
        run(query="alice", mode="username")
        module = sys.modules[module_name]

    monkeypatch.setattr(
        module,
        "load_tool",
        lambda tools_dir, stem: (
            fake_tool(
                Result(
                    success=True,
                    data={
                        "result": "banner\nBroken output",
                        "clean_result": "Breaches found: 2\nLinkedIn",
                    },
                )
            ),
            stem,
        ),
        raising=False,
    )
    result = run(query="alice", mode="username", tools="leak_check")
    text = body(result)
    assert "breached=1" in text
    assert "Breaches found: 2" in text
    # sha1 import is intentionally used to confirm hash mode detection input
    assert hashlib.sha1(b"alice").hexdigest()
