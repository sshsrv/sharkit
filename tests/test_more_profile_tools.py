"""Offline tests for the additional keyless profile/pivot tools."""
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


def run(stem: str, **options: str) -> Result:
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None, f"tool {stem} not found"
    tool_class, path = loaded
    context = ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    return tool_class().execute(context)


def body(result: Result) -> str:
    assert result.success, result.error
    return str(result.data.get("result", ""))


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
    def __init__(self, replies: dict[str, Response], calls: list[str]) -> None:
        self._replies = replies
        self._calls = calls

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> Response:
        self._calls.append(url)
        matches = [key for key in self._replies if key in url]
        if not matches:
            return response({}, 404)
        return self._replies[max(matches, key=lambda key: url.rfind(key))]


def stub_http(
    monkeypatch: pytest.MonkeyPatch, stem: str, replies: dict[str, Response]
) -> list[str]:
    calls: list[str] = []
    assert load_tool(TOOLS_DIR, stem) is not None
    module = sys.modules[f"sharkit._dynamic.{Path(stem).name}"]
    monkeypatch.setattr(module, "HttpClient", lambda *a, **kw: FakeClient(replies, calls))
    return calls


# --- discord_invite -----------------------------------------------------------


INVITE_PAYLOAD = {
    "code": "discord-api",
    "guild": {
        "id": "81384788765712384",
        "name": "Discord API",
        "icon": "a_abc123",
        "vanity_url_code": "discord-api",
        "verification_level": 3,
        "features": ["COMMUNITY", "VANITY_URL"],
    },
    "channel": {"name": "rules"},
    "approximate_member_count": 39825,
    "approximate_presence_count": 14849,
}


def test_discord_invite_parses_server(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/gaming/discord_invite"
    stub_http(monkeypatch, stem, {"discord.com": response(INVITE_PAYLOAD)})
    text = body(run(stem, code="https://discord.gg/discord-api"))
    assert "Server: Discord API (81384788765712384)" in text
    assert "Members: 39825" in text
    assert "Online: 14849" in text
    assert "Channel: rules" in text
    assert "Verification level: 3" in text
    assert ".gif" in text


def test_discord_invite_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/gaming/discord_invite"
    stub_http(
        monkeypatch,
        stem,
        {
            "discord.com": response({}, 404),
            "discordlookup.net": response(INVITE_PAYLOAD),
        },
    )
    text = body(run(stem, code="discord-api"))
    assert "fallback" in text


def test_discord_invite_validation() -> None:
    result = run("osint/recon/gaming/discord_invite", code="bad code!")
    assert not result.success


# --- keybase_lookup -----------------------------------------------------------


KEYBASE_PAYLOAD = {
    "status": {"code": 0, "name": "OK"},
    "them": [
        {
            "basics": {"username": "max", "ctime": 1391481600},
            "profile": {
                "full_name": "Max Krohn",
                "location": "New York, NY",
                "bio": "Keybase co-founder",
            },
            "proofs_summary": {
                "by_presentation_group": {
                    "github": [{"nametag": "maxtaco"}],
                    "twitter": [{"nametag": "maxtaco"}],
                }
            },
            "cryptocurrency_addresses": {
                "bitcoin": [{"address": "1BYzrCvfbn81dfiksmD1Bdgt8pgLi1SD7Z"}]
            },
            "public_keys": {"eldest_key_fingerprint": "8efbe2e4dd56b352"},
        }
    ],
}


def test_keybase_lookup_correlates_accounts(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/keybase_lookup"
    stub_http(monkeypatch, stem, {"keybase.io": response(KEYBASE_PAYLOAD)})
    text = body(run(stem, username="max"))
    assert "Keybase user: max" in text
    assert "Full name: Max Krohn" in text
    assert "github: maxtaco" in text
    assert "twitter: maxtaco" in text
    assert "1BYzrCvfbn81dfiksmD1Bdgt8pgLi1SD7Z" in text
    assert "PGP fingerprint" in text


def test_keybase_lookup_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/keybase_lookup"
    stub_http(monkeypatch, stem, {"keybase.io": response({"them": None})})
    result = run(stem, username="nobody")
    assert not result.success
    assert "No Keybase user" in str(result.error)


# --- github_lookup ------------------------------------------------------------


GITHUB_PAYLOAD = {
    "login": "octocat",
    "id": 583231,
    "name": "The Octocat",
    "bio": "A cat",
    "location": "San Francisco",
    "company": "@github",
    "blog": "https://github.blog",
    "email": None,
    "twitter_username": None,
    "followers": 25662,
    "following": 9,
    "public_repos": 8,
    "public_gists": 8,
    "created_at": "2011-01-25T18:44:36Z",
    "updated_at": "2026-11-22T00:00:00Z",
    "avatar_url": "https://avat.githubusercontent.com/u/583231?v=4",
    "html_url": "https://github.com/octocat",
}


def test_github_lookup_parses_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/github_lookup"
    stub_http(monkeypatch, stem, {"api.github.com": response(GITHUB_PAYLOAD)})
    text = body(run(stem, username="octocat"))
    assert "GitHub user: octocat (#583231)" in text
    assert "Name: The Octocat" in text
    assert "Followers: 25662  Following: 9" in text
    assert "Created: 2011-01-25" in text


def test_github_lookup_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/github_lookup"
    stub_http(monkeypatch, stem, {"api.github.com": response({}, 403)})
    result = run(stem, username="octocat")
    assert not result.success
    assert "rate limit" in str(result.error)


# --- mastodon_lookup ----------------------------------------------------------


MASTODON_PAYLOAD = {
    "acct": "Gargron",
    "display_name": "Eugen Rochko",
    "note": "<p>Executive <b>Strategy</b> &amp; Product Advisor.</p>",
    "followers_count": 382281,
    "following_count": 771,
    "statuses_count": 83130,
    "created_at": "2016-03-16T00:00:00.000Z",
    "bot": False,
    "locked": False,
    "url": "https://mastodon.social/@Gargron",
    "fields": [{"name": "GitHub", "value": '<a href="https://github.com/Gargron">gh</a>'}],
}


def test_mastodon_lookup_parses_account(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/mastodon_lookup"
    calls = stub_http(
        monkeypatch, stem, {"mastodon.social": response(MASTODON_PAYLOAD)}
    )
    text = body(run(stem, acct="@Gargron@mastodon.social"))
    assert "Mastodon account: @Gargron" in text
    assert "Display name: Eugen Rochko" in text
    assert "Bio: Executive Strategy & Product Advisor." in text
    assert "Followers: 382281" in text
    assert "Fields: GitHub: gh" in text
    assert "mastodon.social/api/v1/accounts/lookup" in calls[0]


def test_mastodon_lookup_rejects_bad_instance() -> None:
    result = run("osint/recon/usernames/mastodon_lookup", acct="user@evil host")
    assert not result.success


# --- hackernews_lookup --------------------------------------------------------


HN_PAYLOAD = {
    "id": "pg",
    "created": 1160418092,
    "karma": 157316,
    "about": "Bug fixer.",
    "submitted": [39667625, 37278578, 37278345],
}


def test_hackernews_lookup_parses_user(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/hackernews_lookup"
    stub_http(
        monkeypatch, stem, {"hacker-news.firebaseio.com": response(HN_PAYLOAD)}
    )
    text = body(run(stem, username="pg"))
    assert "Hacker News user: pg" in text
    assert "Joined: 2006-10-09" in text
    assert "Karma: 157316" in text
    assert "Submissions: 3" in text
    assert "item?id=39667625" in text


def test_hackernews_lookup_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/hackernews_lookup"
    stub_http(
        monkeypatch, stem, {"hacker-news.firebaseio.com": response(None, 200)}
    )
    result = run(stem, username="nobody")
    assert not result.success
