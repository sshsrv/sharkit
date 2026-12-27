"""Offline tests for unified profiling and two-handle correlation.

Every pivot tool is stubbed at its module level, so no network is used.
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
PIVOTS = (
    "osint/recon/usernames/keybase_lookup",
    "osint/recon/usernames/github_lookup",
    "osint/recon/usernames/mastodon_lookup",
    "osint/recon/usernames/bluesky_lookup",
    "osint/recon/usernames/telegram_profile",
    "osint/recon/usernames/hackernews_lookup",
)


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
    def __init__(self, replies: dict[str, Response]) -> None:
        self._replies = replies

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def get(self, url: str, **kwargs: Any) -> Response:
        matches = [key for key in self._replies if key in url]
        if not matches:
            return response({}, 404)
        return self._replies[max(matches, key=len)]

    def post_json(self, url: str, payload: Any, **kwargs: Any) -> Response:
        return self.get(url)


def replies_for(
    username: str,
    *,
    email: str,
    pgp: str,
    github: str,
    btc: str,
    avatar: str,
    name: str,
    location: str = "Madrid",
) -> dict[str, Response]:
    """Build a complete set of pivot replies for one identity."""
    return {
        f"usernames={username}": response(
            {
                "them": [
                    {
                        "basics": {"username": username, "ctime": 1391481600},
                        "profile": {
                            "full_name": name,
                            "location": location,
                            "bio": "public bio",
                        },
                        "proofs_summary": {
                            "by_presentation_group": {
                                "github": [{"nametag": github}],
                                "twitter": [{"nametag": f"{username}_tw"}],
                            }
                        },
                        "cryptocurrency_addresses": {
                            "bitcoin": [{"address": btc}]
                        },
                        "public_keys": {"eldest_key_fingerprint": pgp},
                    }
                ]
            }
        ),
        f"/users/{username}": response(
            {
                "login": username,
                "id": 1,
                "name": name,
                "bio": "public bio",
                "location": location,
                "company": "-",
                "blog": f"https://{username}.example",
                "email": email,
                "twitter_username": None,
                "followers": 1,
                "following": 2,
                "public_repos": 3,
                "public_gists": 0,
                "created_at": "2020-01-01T00:00:00Z",
                "updated_at": "2020-01-01T00:00:00Z",
                "avatar_url": avatar,
                "html_url": f"https://github.com/{username}",
            }
        ),
        f"acct={username}": response(
            {
                "acct": username,
                "display_name": name,
                "note": "public bio",
                "followers_count": 1,
                "following_count": 2,
                "statuses_count": 3,
                "created_at": "2020-01-01T00:00:00.000Z",
                "bot": False,
                "locked": False,
                "url": f"https://mastodon.social/@{username}",
                "fields": [{"name": "GitHub", "value": f"https://github.com/{github}"}],
            }
        ),
        f"actor={username}": response(
            {
                "did": f"did:plc:{username}",
                "handle": f"{username}.bsky.social",
                "displayName": name,
                "description": "public bio",
                "followersCount": 1,
                "followsCount": 2,
                "postsCount": 3,
                "avatar": avatar,
            }
        ),
        f"t.me/{username}": response(
            (
                "<html><head>"
                f'<meta property="og:title" content="{name}">'
                '<meta property="og:description" content="public bio">'
                f'<meta property="og:image" content="{avatar}">'
                "</head></html>"
            ).encode()
        ),
        f"user/{username}.json": response(
            {
                "id": username,
                "created": 1577836800,
                "karma": 10,
                "about": "public bio",
                "submitted": [1, 2],
            }
        ),
    }


KEY_PREFIXES = {
    "osint/recon/usernames/keybase_lookup": "usernames=",
    "osint/recon/usernames/github_lookup": "/users/",
    "osint/recon/usernames/mastodon_lookup": "acct=",
    "osint/recon/usernames/bluesky_lookup": "actor=",
    "osint/recon/usernames/telegram_profile": "t.me/",
    "osint/recon/usernames/hackernews_lookup": "user/",
}


def identity(username: str, suffix: str) -> dict[str, dict[str, Response]]:
    flat = replies_for(
        username,
        email=f"{suffix}@example.com",
        pgp=f"fingerprint{suffix}",
        github=f"gh{suffix}",
        btc="1" + "A" * 25 + suffix[:2],
        avatar=f"https://cdn.example/{suffix}.png",
        name=f"Name {suffix}",
    )
    return {
        stem: {key: value for key, value in flat.items() if key.startswith(prefix)}
        for stem, prefix in KEY_PREFIXES.items()
    }


def per_tool(flat: dict[str, Response]) -> dict[str, dict[str, Response]]:
    return {
        stem: {key: value for key, value in flat.items() if key.startswith(prefix)}
        for stem, prefix in KEY_PREFIXES.items()
    }


def stub_pivots(
    monkeypatch: pytest.MonkeyPatch,
    replies: dict[str, dict[str, Response]],
) -> None:
    for stem in PIVOTS:
        assert load_tool(TOOLS_DIR, stem) is not None
        module = sys.modules[f"sharkit._dynamic.{Path(stem).name}"]
        tool_replies = replies.get(stem, {})
        monkeypatch.setattr(
            module,
            "HttpClient",
            lambda *args, tool_replies=tool_replies, **kwargs: FakeClient(
                tool_replies
            ),
        )


def test_profile_report_aggregates_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_pivots(monkeypatch, identity("alice", "alice"))
    text = body(
        run(
            "osint/recon/usernames/profile_report",
            identifier="alice",
            preset="social",
        )
    )
    assert "Unified profile: alice" in text
    assert "tools: 6 | ok: 6 | unavailable: 0" in text
    for tool in ("keybase_lookup", "github_lookup", "bluesky_lookup"):
        assert f"=== {tool} ===" in text
    assert "--- Consolidated identifiers ---" in text
    assert "alice@example.com" in text
    assert "fingerprintalice" in text


def test_profile_report_shows_unavailable_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replies = identity("alice", "alice")
    replies["osint/recon/usernames/telegram_profile"] = {}
    stub_pivots(monkeypatch, replies)
    text = body(run("osint/recon/usernames/profile_report", identifier="alice"))
    assert "unavailable: 1" in text
    assert "Unavailable sources: telegram_profile" in text


def test_profile_report_explicit_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_pivots(monkeypatch, identity("alice", "alice"))
    text = body(
        run(
            "osint/recon/usernames/profile_report",
            identifier="alice",
            tools="github_lookup,keybase_lookup",
        )
    )
    assert "tools: 2 | ok: 2" in text
    assert "=== bluesky_lookup ===" not in text


def test_profile_correlate_finds_shared_identifiers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    left = identity("alice", "shared")
    right = replies_for(
        "bob",
        email="shared@example.com",
        pgp="fingerprintshared",
        github="ghshared",
        btc="1" + "A" * 25 + "sh",
        avatar="https://cdn.example/shared.png",
        name="Name shared",
    )
    stub_pivots(
        monkeypatch,
        {stem: {**left[stem], **per_tool(right)[stem]} for stem in PIVOTS},
    )
    text = body(
        run("osint/recon/usernames/profile_correlate", left="alice", right="bob")
    )
    assert "Correlation: @alice vs @bob" in text
    assert "Shared identifiers" in text
    assert "shared@example.com" in text
    assert "Score:" in text
    assert "Caveat:" in text


def test_profile_correlate_no_shared_identifiers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    left = identity("alice", "aaa")
    right = replies_for(
        "bob",
        email="bbb@example.com",
        pgp="fingerprintbbb",
        github="ghbbb",
        btc="1" + "B" * 25 + "bb",
        avatar="https://cdn.example/bbb.png",
        name="Name bbb",
        location="Berlin",
    )
    stub_pivots(
        monkeypatch,
        {stem: {**left[stem], **per_tool(right)[stem]} for stem in PIVOTS},
    )
    text = body(
        run("osint/recon/usernames/profile_correlate", left="alice", right="bob")
    )
    assert "Shared identifiers: none found." in text
    assert "Score: 0/100 (none overlap)" in text


def test_profile_tools_validation() -> None:
    missing = run("osint/recon/usernames/profile_report")
    assert not missing.success
    same = run(
        "osint/recon/usernames/profile_correlate", left="alice", right="@alice"
    )
    assert not same.success
    assert "different" in str(same.error)


AGGREGATOR_PIVOTS = (
    "osint/recon/usernames/sherlock",
    "osint/recon/usernames/maigret",
    "osint/recon/hybrid/blackbird",
    "osint/recon/usernames/socialscan",
)


def stub_aggregators(
    monkeypatch: pytest.MonkeyPatch,
    outputs: dict[str, str],
) -> None:
    from sharkit.tools.manager import ToolManager

    # Clean CI environments have no external tools installed; stub the gate.
    monkeypatch.setattr(ToolManager, "is_installed", lambda self, name: True)
    for stem in AGGREGATOR_PIVOTS:
        assert load_tool(TOOLS_DIR, stem) is not None
        module = sys.modules[f"sharkit._dynamic.{Path(stem).name}"]

        def fake_run_external_tool(
            *args: Any,
            _stem: str = stem,
            **kwargs: Any,
        ) -> Result:
            text = outputs.get(_stem, "")
            return Result(
                success=True,
                data={
                    "result": text,
                    "clean_result": text,
                    "raw": text,
                    "output_file": None,
                },
            )

        monkeypatch.setattr(module, "run_external_tool", fake_run_external_tool)


def test_profile_report_aggregators_deduped_with_confidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outputs = {
        "osint/recon/usernames/sherlock": (
            "[*] Checking username alice on:\n"
            "[+] GitHub: https://github.com/alice\n"
            "[+] Reddit: https://www.reddit.com/user/alice\n"
        ),
        "osint/recon/usernames/maigret": (
            "[*] Checking username alice on:\n"
            "[+] GitHub: https://github.com/alice\n"
            "[+] Mastodon: https://mastodon.social/@alice\n"
        ),
        "osint/recon/hybrid/blackbird": (
            "[+] GitHub: https://github.com/alice\n"
            "[+] Keybase: https://keybase.io/alice\n"
        ),
        "osint/recon/usernames/socialscan": (
            "username alice is taken on GitHub\n"
            "url: https://github.com/alice\n"
        ),
    }
    stub_aggregators(monkeypatch, outputs)
    text = body(
        run(
            "osint/recon/usernames/profile_report",
            identifier="alice",
            preset="aggregators",
        )
    )
    assert "Preset: aggregators" in text
    assert "tools: 4 | ok: 4 | unavailable: 0" in text
    for tool in ("sherlock", "maigret", "blackbird", "socialscan"):
        assert f"=== {tool} ===" in text
    assert "https://github.com/alice" in text
    # Dedupe: the same URL should be shown once in consolidated identifiers.
    assert text.count("github.com/alice (") == 1
    # Aggregator confidence is medium.
    assert "[medium]" in text
    assert "Source agreement:" in text


def test_profile_report_prefers_high_confidence_native_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Native GitHub lookup returns the profile URL (high confidence).
    stub_pivots(monkeypatch, identity("alice", "alice"))
    # Aggregator also returns the same GitHub URL (medium confidence).
    assert load_tool(TOOLS_DIR, "osint/recon/usernames/sherlock") is not None
    sherlock_mod = sys.modules["sharkit._dynamic.sherlock"]
    monkeypatch.setattr(
        sherlock_mod,
        "run_external_tool",
        lambda *args, **kwargs: Result(
            success=True,
            data={
                "result": "[+] GitHub: https://github.com/alice\n",
                "clean_result": "[+] GitHub: https://github.com/alice\n",
            },
        ),
    )
    text = body(
        run(
            "osint/recon/usernames/profile_report",
            identifier="alice",
            tools="github_lookup,sherlock",
        )
    )
    # The consolidated URL should be attributed to the native source, not sherlock.
    assert "github.com/alice (github_lookup) [high]" in text
    assert "github.com/alice (sherlock)" not in text


def test_profile_correlate_ignores_generic_assets_and_quoted_handles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Both sides share only generic telegram logo asset + quoted handle + a real email.
    left = identity("alice", "leftonly")
    right = identity("bob", "rightonly")
    # Inject generic/quoted noise into telegram_profile responses on both sides.
    left["osint/recon/usernames/telegram_profile"] = {
        "t.me/alice": response(

                b"<html><head>"
                b'<meta property="og:title" content="Alice">'
                b'<meta property="og:description" content="via @quotedperson public bio">'
                b'<meta property="og:image" content="https://telegram.org/img/t_logo_2x.png">'
                b"</head></html>"

        )
    }
    right["osint/recon/usernames/telegram_profile"] = {
        "t.me/bob": response(

                b"<html><head>"
                b'<meta property="og:title" content="Bob">'
                b'<meta property="og:description" content="via @quotedperson other bio">'
                b'<meta property="og:image" content="https://telegram.org/img/t_logo_2x.png">'
                b"</head></html>"

        )
    }
    # Give both sides the same real email so there is a legitimate match.
    left["osint/recon/usernames/github_lookup"] = {
        "/users/alice": response(
            {
                "login": "alice",
                "id": 1,
                "name": "Name left",
                "bio": "bio",
                "location": "Madrid",
                "company": "-",
                "blog": "https://alice.example",
                "email": "shared-real@example.com",
                "twitter_username": None,
                "followers": 1,
                "following": 2,
                "public_repos": 3,
                "public_gists": 0,
                "created_at": "2020-01-01T00:00:00Z",
                "updated_at": "2020-01-01T00:00:00Z",
                "avatar_url": "https://cdn.example/left.png",
                "html_url": "https://github.com/alice",
            }
        )
    }
    right["osint/recon/usernames/github_lookup"] = {
        "/users/bob": response(
            {
                "login": "bob",
                "id": 2,
                "name": "Name right",
                "bio": "bio",
                "location": "Berlin",
                "company": "-",
                "blog": "https://bob.example",
                "email": "shared-real@example.com",
                "twitter_username": None,
                "followers": 1,
                "following": 2,
                "public_repos": 3,
                "public_gists": 0,
                "created_at": "2020-01-01T00:00:00Z",
                "updated_at": "2020-01-01T00:00:00Z",
                "avatar_url": "https://cdn.example/right.png",
                "html_url": "https://github.com/bob",
            }
        )
    }

    stub_pivots(
        monkeypatch,
        {stem: {**left.get(stem, {}), **right.get(stem, {})} for stem in PIVOTS},
    )

    text = body(
        run("osint/recon/usernames/profile_correlate", left="alice", right="bob")
    )
    # Real shared email is kept.
    assert "shared-real@example.com" in text
    # Generic telegram asset and quoted handle must NOT be treated as shared.
    assert "t_logo" not in text.lower()
    assert "telegram.org/img" not in text.lower()
    assert "quotedperson" not in text.lower()
    # Score should reflect only the real match, not the generic noise.
    assert "Score: 0/100" not in text
