"""Offline tests for web_fetch."""
from __future__ import annotations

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
    loaded = load_tool(TOOLS_DIR, "osint/recon/web/web_fetch")
    assert loaded is not None
    tool_class, path = loaded
    context = ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    return tool_class().execute(context)


def body(result: Result) -> str:
    assert result.success, result.error
    return str(result.data.get("result", ""))


def html_response(body_text: str, url: str, status: int = 200) -> Response:
    return Response(
        status_code=status,
        headers={"content-type": "text/html; charset=utf-8"},
        content=body_text.encode("utf-8"),
        duration=0.0,
        url=url,
        protocol="https",
    )


class FakeClient:
    def __init__(self, replies: dict[str, Response]) -> None:
        self._replies = replies
        self.requested: list[str] = []

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> Response:
        self.requested.append(url)
        for key, value in self._replies.items():
            if key in url:
                return value
        return html_response("", url, 404)


def stub_client(monkeypatch: pytest.MonkeyPatch, replies: dict[str, Response]) -> FakeClient:
    module_name = "sharkit._dynamic.web_fetch"
    module = sys.modules.get(module_name)
    if module is None:
        run(url="https://example.test")
        module = sys.modules[module_name]
    fake = FakeClient(replies)
    monkeypatch.setattr(
        module, "HttpClient", lambda *args, **kwargs: fake, raising=False
    )
    return fake


def test_web_fetch_missing_url() -> None:
    result = run()
    assert result.success is False
    assert "url" in (result.error or "")


def test_web_fetch_metadata_and_emails(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_client(
        monkeypatch,
        {
            "https://example.test": html_response(
                (
                    "<html><head><title>Example Site</title>"
                    '<meta name="description" content="Public records">'
                    '<meta property="og:title" content="Example OG">'
                    '<link rel="canonical" href="https://example.test/home">'
                    "</head><body>"
                    '<a href="mailto:admin@example.test">Contact</a>'
                    "<p>Reach ops@example.test for details.</p>"
                    '<a href="https://example.test/a">A</a>'
                    '<a href="https://other.test/x">External</a>'
                    "</body></html>"
                ),
                "https://example.test/",
            )
        },
    )
    result = run(url="https://example.test", format="meta")
    text = body(result)
    assert "Web fetch:" in text
    assert "Title: Example Site" in text
    assert "Meta description: Public records" in text
    assert "Canonical: https://example.test/home" in text
    assert "admin@example.test" in text
    pages = result.data.get("pages")
    assert isinstance(pages, list) and pages[0]["title"] == "Example Site"


def test_web_fetch_depth_one_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    link_block = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(12))
    replies = {
        "https://example.test": html_response(
            f"<html><head><title>Root</title></head><body>{link_block}</body></html>",
            "https://example.test/",
        )
    }
    for i in range(12):
        url = f"https://example.test/p{i}"
        replies[url] = html_response(
            f"<html><head><title>Page {i}</title></head><body>content</body></html>",
            url,
        )
    fake = stub_client(monkeypatch, replies)
    result = run(url="https://example.test", depth="1")
    assert result.success
    pages = result.data.get("pages")
    assert isinstance(pages, list)
    assert 2 <= len(pages) <= 8
    assert len(fake.requested) <= 8


def test_web_fetch_challenge_not_dumped(monkeypatch: pytest.MonkeyPatch) -> None:
    challenge = (
        "<html><head><title>Just a moment...</title></head><body>"
        "Please wait a moment while we verify you are human. "
        "challenge-platform script..."
        "</body></html>"
    )
    stub_client(
        monkeypatch,
        {"guns.lol": html_response(challenge, "https://guns.lol/challenge")},
    )
    result = run(url="https://guns.lol/challenge")
    text = body(result)
    assert "challenge detected: content not retrievable without a browser" in text
    assert "challenge-platform" not in text
    challenges = result.data.get("challenges")
    assert isinstance(challenges, list) and len(challenges) == 1
