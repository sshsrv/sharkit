"""Offline aggregation test for domain_profile; every loaded tool is faked."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"
CONFIG_DIR = Path("/tmp")
STEM = "osint/recon/domains/domain_profile"


def run(**options: str) -> Result:
    loaded = load_tool(TOOLS_DIR, STEM)
    assert loaded is not None
    tool_class, path = loaded
    return tool_class().execute(
        ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    )


def test_domain_profile_aggregates_failure_and_email_pivot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loaded = load_tool(TOOLS_DIR, STEM)
    assert loaded is not None
    module = sys.modules[f"sharkit._dynamic.{Path(STEM).name}"]
    calls: list[tuple[str, dict[str, str]]] = []
    outputs: dict[str, Result] = {
        "dns_lookup": Result(
            success=True,
            data={"result": "\n".join(f"dns line {i}" for i in range(30)) + "\ndns@example.com"},
        ),
        "crtsh": Result(
            success=True,
            data={"result": "Certificate Transparency\n  contact security@example.com"},
        ),
        "whois_lookup": Result(success=False, error="WHOIS server unavailable"),
    }

    class FakeTool:
        def __init__(self, name: str) -> None:
            self.name = name

        def execute(self, context: ExecutionContext) -> Result:
            calls.append((self.name, dict(context.options)))
            return outputs.get(
                self.name, Result(success=True, data={"result": f"{self.name}: ok"})
            )

    def fake_load_tool(tools_dir: Path, stem: str) -> tuple[type, str] | None:
        name = Path(stem).name
        if name == "well_known_enum":
            return None

        class BoundFakeTool(FakeTool):
            def __init__(self, tool_name: str = name) -> None:
                super().__init__(tool_name)

        return BoundFakeTool, f"fake/{name}"

    monkeypatch.setattr(module, "load_tool", fake_load_tool)
    result = run(domain="example.com")
    text = str(result.data.get("result", ""))
    assert result.success, result.error
    assert "Domain profile: example.com" in text
    assert "Sources: 9 | ok: 7 | failed: 2 | unavailable: 1" in text
    assert "=== dns_lookup ===" in text
    assert "... 6 more lines omitted" in text
    assert "failed: WHOIS server unavailable" in text
    assert "unavailable: unavailable" in text
    assert "--- Pivots discovered ---" in text
    assert "dns@example.com (dns_lookup)" in text
    assert "security@example.com (crtsh)" in text
    assert "is not a negative result" in text
    assert result.data["sources_ok"] == [
        "dns_lookup",
        "crtsh",
        "ssl_check",
        "http_headers",
        "wayback_check",
        "urlscan_search",
        "github_commit_emails",
    ]
    assert result.data["sources_failed"] == {
        "whois_lookup": "WHOIS server unavailable",
        "well_known_enum": "unavailable",
    }
    assert result.data["emails"] == ["dns@example.com", "security@example.com"]
    assert ("whois_lookup", {"query": "example.com"}) in calls
    assert ("http_headers", {"url": "https://example.com"}) in calls
    assert ("github_commit_emails", {"domain": "example.com"}) in calls


def test_domain_profile_validates_domain() -> None:
    missing = run()
    assert not missing.success
    assert "domain" in str(missing.error)
    invalid = run(domain="https://example.com/x")
    assert not invalid.success
    assert "bare domain" in str(invalid.error)


def test_domain_profile_resolves_optional_tools_by_stem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loaded = load_tool(TOOLS_DIR, STEM)
    assert loaded is not None
    module = sys.modules[f"sharkit._dynamic.{Path(STEM).name}"]
    stems: list[str] = []

    def fake_load_tool(tools_dir: Path, stem: str) -> tuple[type, str] | None:
        stems.append(stem)
        return None

    monkeypatch.setattr(module, "load_tool", fake_load_tool)
    result = run(domain="example.test")
    assert result.success
    assert "well_known_enum" in stems
    assert "github_commit_emails" in stems
    assert "osint/recon/domains/dns_lookup" in stems
    assert result.data["sources_ok"] == []
