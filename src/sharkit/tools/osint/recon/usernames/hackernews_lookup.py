from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

HN_API = "https://hacker-news.firebaseio.com/v0/user/{username}.json"


class HackernewsLookupTool(Tool):
    metadata = ToolMetadata(
        name="hackernews_lookup",
        description="Look up a public Hacker News user profile",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#FF6600",
        examples=["sharkit run hackernews_lookup --username pg"],
        tags=["hackernews", "username", "profile", "karma"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Hacker News username to look up",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip()
        if not username or not re.fullmatch(r"[A-Za-z0-9_-]{2,30}", username):
            return Result(
                success=False,
                error="Hacker News username must be 2-30 letters, digits, - or _.",
            )

        url = HN_API.format(username=quote(username, safe=""))
        try:
            with HttpClient() as client:
                response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"Hacker News user not found or unavailable (HTTP {response.status_code}).",
            )
        try:
            profile = json.loads(response.content)
        except Exception:
            return Result(success=False, error="Failed to parse Hacker News response.")
        if not isinstance(profile, dict) or not profile.get("id"):
            return Result(success=False, error=f"Hacker News user not found: {username}")

        created = profile.get("created")
        joined = (
            datetime.fromtimestamp(created, tz=UTC).strftime("%Y-%m-%d")
            if isinstance(created, (int, float))
            else "-"
        )
        submitted = profile.get("submitted") or []
        count = len(submitted) if isinstance(submitted, list) else 0
        about = str(profile.get("about") or "").strip()
        about_clean = re.sub(r"\s+", " ", about) if about else "-"
        lines = [
            f"Hacker News user: {profile.get('id')}",
            f"  Joined: {joined}",
            f"  Karma: {profile.get('karma', 0)}",
            f"  Submissions: {count}",
            f"  About: {about_clean}",
        ]
        if isinstance(submitted, list) and submitted:
            recent = submitted[:5]
            lines.append(
                "  Recent item IDs: "
                + ", ".join(str(item) for item in recent)
                + (" ..." if count > len(recent) else "")
            )
            lines.append(
                "  Item URLs: "
                + " ".join(f"https://news.ycombinator.com/item?id={i}" for i in recent[:3])
            )
        lines.append("  Source: Hacker News public Firebase API (no authentication).")
        return Result(success=True, data={"result": "\n".join(lines)})
