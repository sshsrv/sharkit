"""Offline tests for GitHub identity-pivot tools (no network, no sleeps)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from sharkit.network.client import Response
from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"
CONFIG_DIR = Path("/tmp")
COMMIT_STEM = "osint/recon/identity/github_commit_emails"
ORG_STEM = "osint/recon/identity/org_link_analyzer"


def response(payload: Any, status: int = 200) -> Response:
    content = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return Response(
        status_code=status,
        headers={},
        content=content,
        duration=0.0,
        url="https://example.test",
        protocol="https",
    )


class FakeClient:
    """Route by the longest matching URL substring, like the CLI tests do."""

    def __init__(self, replies: dict[str, Response]) -> None:
        self.replies = replies

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> Response:
        matches = [key for key in self.replies if key in url]
        if not matches:
            return response({}, 404)
        return self.replies[max(matches, key=len)]


class FakeLimiter:
    instances: list[FakeLimiter] = []

    def __init__(
        self,
        config_dir: Path,
        service: str,
        *,
        min_interval: float = 1.0,
        cooldown: float = 60.0,
    ) -> None:
        self.service = service
        self.min_interval = min_interval
        self.waits = 0
        self.errors = 0
        FakeLimiter.instances.append(self)

    def wait(self) -> float:
        self.waits += 1
        return 0.0

    def note_error(self, seconds: float | None = None) -> None:
        self.errors += 1


def run(stem: str, **options: str) -> Result:
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None, f"tool {stem} not found"
    tool_class, path = loaded
    context = ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    return tool_class().execute(context)


def body(result: Result) -> str:
    assert result.success, result.error
    return str(result.data.get("result", ""))


def stub(monkeypatch: pytest.MonkeyPatch, stem: str, replies: dict[str, Response]) -> None:
    assert load_tool(TOOLS_DIR, stem) is not None
    module = sys.modules[f"sharkit._dynamic.{Path(stem).name}"]
    monkeypatch.setattr(
        module,
        "HttpClient",
        lambda *args, replies=replies, **kwargs: FakeClient(replies),
    )
    monkeypatch.setattr(module, "Limiter", FakeLimiter)
    FakeLimiter.instances = []


def test_commit_emails_finds_commits_readme_and_security_txt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies = {
        "/users/alice/repos?per_page=2": response(
            [
                {
                    "name": "widget",
                    "default_branch": "main",
                    "html_url": "https://github.com/alice/widget",
                }
            ]
        ),
        "/repos/alice/widget/commits?per_page=5": response(
            [
                {
                    "commit": {
                        "author": {"email": "alice@example.com"},
                        "committer": {"email": "alice@example.com"},
                    }
                },
                {
                    "commit": {
                        "author": {"email": "alice@other.org"},
                        "committer": {"email": "alice@example.com"},
                    }
                },
            ]
        ),
        "raw.githubusercontent.com/alice/widget/main/README.md": response(
            b"Mail me at readme@example.org or alice@example.com"
        ),
        "example.com/.well-known/security.txt": response(
            b"Contact: mailto:security@example.com\nContact: https://example.com/bug"
        ),
    }
    stub(monkeypatch, COMMIT_STEM, replies)
    result = run(COMMIT_STEM, username="alice", repos="2", domain="example.com")
    text = body(result)
    for email in (
        "alice@example.com",
        "alice@other.org",
        "readme@example.org",
        "security@example.com",
    ):
        assert email in text
        assert email in result.data["emails"]
    sources = result.data["sources"]
    assert isinstance(sources, dict)
    assert "https://github.com/alice/widget" in sources
    assert "https://example.com/.well-known/security.txt" in sources
    assert FakeLimiter.instances[0].waits >= 4
    assert FakeLimiter.instances[0].service == "github_api"


def test_commit_emails_excludes_noreply_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies = {
        "/users/bob/repos?per_page=1": response(
            [{"name": "app", "default_branch": "main"}]
        ),
        "/repos/bob/app/commits?per_page=5": response(
            [
                {
                    "commit": {
                        "author": {"email": "12345+bob@users.noreply.github.com"},
                        "committer": {"email": "bot@users.noreply.github.com"},
                    }
                }
            ]
        ),
        "raw.githubusercontent.com/bob/app/main/README.md": response(
            b"See https://github.com/bob/app"
        ),
    }
    stub(monkeypatch, COMMIT_STEM, replies)
    result = run(COMMIT_STEM, username="bob", repos="1")
    text = body(result)
    assert "noreply" not in text
    assert result.data["emails"] == []


def test_commit_emails_reports_keyless_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub(
        monkeypatch,
        COMMIT_STEM,
        {"/users/alice/repos?per_page=1": response({}, 403)},
    )
    result = run(COMMIT_STEM, username="alice", repos="1")
    assert not result.success
    assert "rate limit" in str(result.error).lower()
    assert "keyless" in str(result.error).lower()
    assert FakeLimiter.instances[0].errors == 1


def test_org_link_labels_declared_and_published(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies = {
        "/users/alice": response(
            {"login": "alice", "type": "User", "company": "@acme"}
        ),
        "/users/acme": response({"login": "acme", "type": "Organization"}),
        "/orgs/acme/repos?per_page=10": response([{"name": "acme-tool"}]),
        "/users/alice/repos?per_page=10": response(
            [{"name": "acme-tool", "default_branch": "main"}]
        ),
        "raw.githubusercontent.com/alice/acme-tool/main/README.md": response(
            b"[![build](https://img.shields.io/badge/build-blue)]"
            b"(https://github.com/acme/acme-tool)"
        ),
        "pypi.org/pypi/acme-tool/json": response(
            {
                "info": {
                    "project_urls": {
                        "Source": "https://github.com/acme/acme-tool"
                    }
                }
            }
        ),
    }
    stub(monkeypatch, ORG_STEM, replies)
    result = run(ORG_STEM, username="alice", org="@acme")
    text = body(result)
    kinds = [rel["kind"] for rel in result.data["relationships"]]  # type: ignore[union-attr]
    assert "declared" in kinds
    assert "co-authored/published" in kinds
    assert "[declared]" in text
    assert "[co-authored/published]" in text
    assert "An organization is not the same identity as a person." in text
    assert FakeLimiter.instances[0].waits >= 5


def test_org_link_weak_inference_is_not_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies = {
        "/users/alice": response({"login": "alice", "type": "User", "company": "-"}),
        "/users/acme": response({"login": "acme", "type": "Organization"}),
        "/orgs/acme/repos?per_page=10": response([{"name": "shared-cli"}]),
        "/users/alice/repos?per_page=10": response(
            [{"name": "shared-cli", "default_branch": "main"}]
        ),
        "pypi.org/pypi/shared-cli/json": response({}, 404),
    }
    stub(monkeypatch, ORG_STEM, replies)
    result = run(ORG_STEM, username="alice", org="acme")
    text = body(result)
    relationships = result.data["relationships"]
    assert isinstance(relationships, list)
    assert len(relationships) == 1
    rel = relationships[0]
    assert isinstance(rel, dict)
    assert rel["kind"] == "inferred"
    assert "weak" in str(rel["confidence"])
    assert "not proof" in str(rel["confidence"])
    assert "[inferred]" in text
    assert "weak" in text
    assert "not proof" in text
    assert "declared" not in text
    assert "co-authored/published" not in text


def test_org_link_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    stub(monkeypatch, ORG_STEM, {"/users/alice": response({}, 429)})
    result = run(ORG_STEM, username="alice")
    assert not result.success
    assert "rate limit" in str(result.error).lower()
    assert "keyless" in str(result.error).lower()
    assert FakeLimiter.instances[0].errors == 1


def test_identity_tools_validate_required_options() -> None:
    for stem in (COMMIT_STEM, ORG_STEM):
        missing = run(stem)
        assert not missing.success
        assert "username" in str(missing.error)
    bad_repos = run(COMMIT_STEM, username="alice", repos="many")
    assert not bad_repos.success
    assert "repos" in str(bad_repos.error)
