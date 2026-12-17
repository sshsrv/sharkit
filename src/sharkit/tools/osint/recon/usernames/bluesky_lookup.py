from __future__ import annotations

import json
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

BLUESKY_API = "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={actor}"


class BlueskyLookupTool(Tool):
    metadata = ToolMetadata(
        name="bluesky_lookup",
        description="Look up a public Bluesky profile by handle",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#0085FF",
        examples=["sharkit run bluesky_lookup --actor bsky.app"],
        tags=["bluesky", "bsky", "profile", "username"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "actor": OptionDefinition(
                name="actor",
                description="Bluesky handle (e.g. user.bsky.social) or DID",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        actor = (context.options.get("actor") or "").strip().lstrip("@")
        if not actor:
            return Result(success=False, error="Option 'actor' is required.")
        if len(actor) > 253 or any(char.isspace() for char in actor):
            return Result(success=False, error="Invalid Bluesky handle or DID.")

        url = BLUESKY_API.format(actor=quote(actor, safe=""))
        try:
            with HttpClient() as client:
                response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"Bluesky profile not found (HTTP {response.status_code}).",
            )
        try:
            profile = json.loads(response.content)
        except Exception:
            return Result(success=False, error="Failed to parse Bluesky response.")
        if not isinstance(profile, dict) or not profile.get("handle"):
            return Result(success=False, error="Bluesky response has no profile.")

        lines = [
            f"Bluesky profile: {profile.get('handle')}",
            f"  Display name: {profile.get('displayName', '-')}",
            f"  DID: {profile.get('did', '-')}",
            f"  Followers: {profile.get('followersCount', 0)}",
            f"  Following: {profile.get('followsCount', 0)}",
            f"  Posts: {profile.get('postsCount', 0)}",
        ]
        description = profile.get("description")
        if description:
            lines.append(f"  Bio: {str(description).replace(chr(10), ' ')}")
        for label, key in (("Avatar", "avatar"), ("Banner", "banner")):
            value = profile.get(key)
            if value:
                lines.append(f"  {label}: {value}")
        associated = profile.get("associated") or {}
        if isinstance(associated, dict):
            feeds = associated.get("feedgens")
            lists = associated.get("lists")
            if feeds or lists:
                lines.append(f"  Feed generators: {feeds or 0}  Lists: {lists or 0}")
        lines.append("  Source: Bluesky public AppView API (no authentication).")
        return Result(success=True, data={"result": "\n".join(lines)})
