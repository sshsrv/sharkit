"""Offline tests for well-known path enumeration."""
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
    loaded = load_tool(TOOLS_DIR, "osint/recon/web/well_known_enum")
    assert loaded is not None
    tool_class, path = loaded
    context = ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    return tool_class().execute(context)


def body(result: Result) -> str:
    assert result.success, result.error
    return str(result.data.get("result", ""))


def make_response(
    status: int, content: str, url: str, content_type: str
) -> Response:
    return Response(
        status_code=status,
        headers={"content-type": content_type},
        content=content.encode("utf-8"),
        duration=0.0,
        url=url,
        protocol="https",
    )


class FakeClient:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.requested: list[str] = []

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> Response:
        self.requested.append(url)
        return self._handler(url)


def stub_client(monkeypatch: pytest.MonkeyPatch, handler: Any) -> FakeClient:
    module_name = "sharkit._dynamic.well_known_enum"
    module = sys.modules.get(module_name)
    if module is None:
        run(domain="example.test")
        module = sys.modules[module_name]
    fake = FakeClient(handler)
    monkeypatch.setattr(module, "HttpClient", lambda *args, **kwargs: fake, raising=False)
    return fake


def test_well_known_missing_domain() -> None:
    result = run()
    assert result.success is False
    assert "domain" in (result.error or "")


def test_security_txt_valid_and_robots_soft_404_not_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(url: str) -> Response:
        if "security.txt" in url:
            return make_response(
                200,
                "Contact: mailto:security@example.test\nExpires: 2027-01-01T00:00:00Z\n",
                url,
                "text/plain",
            )
        if "robots.txt" in url:
            return make_response(
                200,
                "<html><head><title>404 Not Found</title></head><body>Not found</body></html>",
                url,
                "text/html",
            )
        return make_response(404, "", url, "text/plain")

    fake = stub_client(monkeypatch, handler)
    result = run(domain="example.test")
    text = body(result)
    assert "[FOUND] https://example.test/.well-known/security.txt" in text
    assert "security@example.test" in text
    assert "[MISSING] https://example.test/robots.txt" in text
    assert "[FOUND] https://example.test/robots.txt" not in text
    emails = result.data.get("emails")
    assert isinstance(emails, list) and "security@example.test" in emails
    findings = result.data.get("findings")
    assert isinstance(findings, list)
    robots = [f for f in findings if f["path"] == "/robots.txt"]
    assert robots and robots[0]["status"] == "missing"
    # www fallback must not have been tried for paths that already answered 200.
    assert not any(
        "www.example.test" in u
        for u in fake.requested
        if "security.txt" in u or "robots.txt" in u
    )


def test_www_fallback_and_mailto_extraction(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(url: str) -> Response:
        if url.startswith("https://www.example.test/.well-known/security.txt"):
            return make_response(
                200,
                "Contact:mailto:ops@www.example.test\nExpires: 2028-01-01T00:00:00Z\n",
                url,
                "text/plain",
            )
        # The bare domain is offline; only the www host publishes security.txt.
        if url.startswith("https://example.test/"):
            return make_response(404, "", url, "text/plain")
        return make_response(404, "", url, "text/plain")

    fake = stub_client(monkeypatch, handler)
    result = run(domain="example.test")
    text = body(result)
    assert "[FOUND] https://www.example.test/.well-known/security.txt" in text
    assert "ops@www.example.test" in text
    assert any("www.example.test" in u for u in fake.requested)


def test_custom_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(url: str) -> Response:
        if "/custom-proof.txt" in url:
            return make_response(
                200,
                "This is a sufficiently long custom file body.",
                url,
                "text/plain",
            )
        return make_response(404, "", url, "text/plain")

    stub_client(monkeypatch, handler)
    result = run(domain="example.test", paths="/custom-proof.txt")
    findings = result.data.get("findings")
    assert isinstance(findings, list)
    custom = [f for f in findings if f["path"] == "/custom-proof.txt"]
    assert custom and custom[0]["status"] == "found"
