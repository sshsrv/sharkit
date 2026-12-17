"""Offline tests for the Discord/Roblox/Steam/Bluesky/Telegram tools.

HTTP is stubbed at the tool-module level, so these tests run without network
access. Live paths are exercised manually against the public APIs.
"""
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


def module_for(stem: str) -> Any:
    return sys.modules[f"sharkit._dynamic.{Path(stem).name}"]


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
    """Context-manager HttpClient replacement driven by a URL -> response map."""

    def __init__(self, replies: dict[str, Response], calls: list[str]) -> None:
        self._replies = replies
        self._calls = calls

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def _match(self, url: str) -> Response:
        matches = [key for key in self._replies if key in url]
        if matches:
            # Prefer the key that occurs latest (most specific path segment).
            return self._replies[max(matches, key=lambda key: url.rfind(key))]
        return response({}, 404)

    def get(self, url: str, **kwargs: Any) -> Response:
        self._calls.append(url)
        return self._match(url)

    def post_json(self, url: str, payload: Any, **kwargs: Any) -> Response:
        self._calls.append(url)
        return self._match(url)


def stub_http(
    monkeypatch: pytest.MonkeyPatch, stem: str, replies: dict[str, Response]
) -> list[str]:
    calls: list[str] = []
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None
    module = module_for(stem)
    monkeypatch.setattr(
        module, "HttpClient", lambda: FakeClient(replies, calls)
    )
    return calls


# --- discord_snowflake --------------------------------------------------------


def test_discord_snowflake_decodes_known_id() -> None:
    result = run("osint/recon/gaming/discord_snowflake", id="155149108183695360")
    text = body(result)
    assert "2016-03-04 03:07:09.922" in text
    assert "Worker: 1  Process: 0  Sequence: 0" in text
    assert "no request made" in text


def test_discord_snowflake_rejects_bad_ids() -> None:
    invalid = run("osint/recon/gaming/discord_snowflake", id="abc")
    assert not invalid.success
    assert "digits" in str(invalid.error)
    short = run("osint/recon/gaming/discord_snowflake", id="123")
    assert not short.success


# --- discord_lookup -----------------------------------------------------------


def test_discord_lookup_worker_path(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/gaming/discord_lookup"
    replies = {
        "workers.dev": response(
            {
                "user": {
                    "id": "155149108183695360",
                    "username": "Dyno",
                    "global_name": "Dyno Bot",
                    "bot": True,
                    "public_flags": 589824,
                    "avatar": "a_abc123",
                },
                "avatar_url_gif": "https://cdn.discordapp.com/avatars/x/a_abc123.gif",
            }
        )
    }
    stub_http(monkeypatch, stem, replies)
    text = body(run(stem, id="155149108183695360"))
    assert "Discord user: Dyno" in text
    assert "Display name: Dyno Bot" in text
    assert "Bot: yes" in text
    assert ".gif" in text


def test_discord_lookup_falls_back_to_lanyard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stem = "osint/recon/gaming/discord_lookup"
    replies = {
        "workers.dev": response({}, 404),
        "lanyard.rest": response(
            {
                "data": {
                    "discord_user": {
                        "id": "155149108183695360",
                        "username": "Dyno",
                        "display_name": "Dyno Display",
                        "avatar": "abc123",
                    }
                }
            }
        ),
    }
    calls = stub_http(monkeypatch, stem, replies)
    text = body(run(stem, id="155149108183695360", source="auto"))
    assert "Lanyard API" in text
    assert ".png" in text
    assert len(calls) == 2


def test_discord_lookup_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/gaming/discord_lookup"
    stub_http(monkeypatch, stem, {"workers.dev": response({}, 404)})
    result = run(stem, id="155149108183695360", source="worker")
    assert not result.success
    assert "No public profile" in str(result.error)


# --- roblox_lookup ------------------------------------------------------------


ROBLOX_REPLIES = {
    "usernames/users": response(
        {"data": [{"id": 156, "name": "builderman"}]}
    ),
    "v1/users/156": response(
        {
            "id": 156,
            "name": "builderman",
            "displayName": "builderman",
            "created": "2006-03-08T17:17:52.9Z",
            "hasVerifiedBadge": True,
            "isBanned": False,
        }
    ),
    "username-history": response(
        {"data": [{"name": "oldname"}, {"name": "othername"}]}
    ),
    "friends/count": response({"count": 3}),
    "followers/count": response({"count": 42}),
    "followings/count": response({"count": 7}),
    "groups/roles": response(
        {
            "data": [
                {
                    "group": {"name": "TBC", "memberCount": 100},
                    "role": {"name": "Owner"},
                }
            ]
        }
    ),
    "avatar-headshot": response(
        {"data": [{"imageUrl": "https://tr.rbxcdn.com/avatar.png"}]}
    ),
}


def test_roblox_lookup_by_username(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/gaming/roblox_lookup"
    calls = stub_http(monkeypatch, stem, ROBLOX_REPLIES)
    text = body(run(stem, username="Builderman"))
    assert "Roblox user: builderman (156)" in text
    assert "Created: 2006-03-08" in text
    assert "Previous names: oldname, othername" in text
    assert "Friends: 3  Followers: 42  Following: 7" in text
    assert "[Owner] TBC (100 members)" in text
    assert "tr.rbxcdn.com" in text
    assert any("usernames/users" in call for call in calls)


def test_roblox_lookup_by_id_skips_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stem = "osint/recon/gaming/roblox_lookup"
    calls = stub_http(monkeypatch, stem, ROBLOX_REPLIES)
    body(run(stem, user_id="156"))
    assert not any("usernames/users" in call for call in calls)


def test_roblox_lookup_validation() -> None:
    neither = run("osint/recon/gaming/roblox_lookup")
    assert not neither.success
    both = run(
        "osint/recon/gaming/roblox_lookup", username="Builderman", user_id="156"
    )
    assert not both.success
    assert "not both" in str(both.error)


# --- steam_lookup -------------------------------------------------------------


STEAM_XML = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<profile>
  <steamID64>76561198081521773</steamID64>
  <steamID><![CDATA[VaIve Software]]></steamID>
  <onlineState><![CDATA[offline]]></onlineState>
  <privacyState>private</privacyState>
  <avatarFull><![CDATA[https://example.test/avatar.jpg]]></avatarFull>
  <memberSince><![CDATA[November 17, 2003]]></memberSince>
  <groups><group><![CDATA[Valve]]></group></groups>
</profile>
"""


def test_steam_lookup_parses_xml(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/gaming/steam_lookup"
    stub_http(monkeypatch, stem, {"steamcommunity.com": response(STEAM_XML)})
    text = body(run(stem, account="valvesoftware"))
    assert "VaIve Software (76561198081521773)" in text
    assert "SteamID32: 121256045" in text
    assert "Created: November 17, 2003" in text
    assert "Groups: Valve" in text


def test_steam_lookup_uses_profiles_url_for_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stem = "osint/recon/gaming/steam_lookup"
    calls = stub_http(
        monkeypatch, stem, {"steamcommunity.com": response(STEAM_XML)}
    )
    body(run(stem, account="76561198081521773"))
    assert calls and "/profiles/76561198081521773" in calls[0]


def test_steam_lookup_validation() -> None:
    result = run("osint/recon/gaming/steam_lookup", account="bad value!")
    assert not result.success


# --- bluesky_lookup -----------------------------------------------------------


def test_bluesky_lookup_parses_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/bluesky_lookup"
    stub_http(
        monkeypatch,
        stem,
        {
            "public.api.bsky.app": response(
                {
                    "did": "did:plc:test",
                    "handle": "user.bsky.social",
                    "displayName": "Test User",
                    "description": "Line one\nline two",
                    "followersCount": 10,
                    "followsCount": 2,
                    "postsCount": 5,
                    "avatar": "https://cdn.bsky.app/avatar",
                }
            )
        },
    )
    text = body(run(stem, actor="@user.bsky.social"))
    assert "Bluesky profile: user.bsky.social" in text
    assert "DID: did:plc:test" in text
    assert "Followers: 10" in text
    assert "Bio: Line one line two" in text


def test_bluesky_lookup_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/bluesky_lookup"
    stub_http(monkeypatch, stem, {"public.api.bsky.app": response({}, 404)})
    result = run(stem, actor="missing.bsky.social")
    assert not result.success
    assert "not found" in str(result.error)


# --- telegram_profile ---------------------------------------------------------


def test_telegram_profile_parses_open_graph(monkeypatch: pytest.MonkeyPatch) -> None:
    stem = "osint/recon/usernames/telegram_profile"
    page = (
        b'<html><head>'
        b'<meta property="og:title" content="Test &amp; Channel">'
        b'<meta property="og:description" content="A public channel">'
        b'<meta property="og:image" content="https://example.test/img.jpg">'
        b'</head></html>'
    )
    stub_http(monkeypatch, stem, {"t.me/": response(page)})
    text = body(run(stem, username="@testchannel"))
    assert "Telegram profile: @testchannel" in text
    assert "Title: Test & Channel" in text
    assert "Description: A public channel" in text
    assert "https://example.test/img.jpg" in text


def test_telegram_profile_requires_public_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stem = "osint/recon/usernames/telegram_profile"
    stub_http(monkeypatch, stem, {"t.me/": response(b"<html><body></body></html>")})
    result = run(stem, username="testchannel")
    assert not result.success
    assert "Open Graph" in str(result.error)


def test_telegram_profile_validation() -> None:
    result = run("osint/recon/usernames/telegram_profile", username="ab")
    assert not result.success
    assert "4-32" in str(result.error)
