from __future__ import annotations

import json
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

USERS_API = "https://users.roblox.com/v1/users"
USERNAME_API = "https://users.roblox.com/v1/usernames/users"
FRIENDS_API = "https://friends.roblox.com/v1/users/{user_id}"
GROUPS_API = "https://groups.roblox.com/v1/users/{user_id}/groups/roles"
THUMB_API = (
    "https://thumbnails.roblox.com/v1/users/avatar-headshot"
    "?userIds={user_id}&size=150x150&format=Png&isCircular=false"
)


def _get_json(url: str) -> dict[str, Any] | None:
    try:
        with HttpClient() as client:
            response = client.get(url, timeout=20, strict=False)
        payload = json.loads(response.content)
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


class RobloxLookupTool(Tool):
    metadata = ToolMetadata(
        name="roblox_lookup",
        description="Roblox profile, friends, groups and name history",
        category="osint.recon.gaming",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E2231A",
        examples=["sharkit run roblox_lookup --username Builderman"],
        tags=["roblox", "profile", "gaming", "username"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Roblox username to resolve",
                required=False,
                default=None,
            ),
            "user_id": OptionDefinition(
                name="user_id",
                description="Numeric Roblox user ID (alternative to username)",
                required=False,
                default=None,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip()
        user_id = (context.options.get("user_id") or "").strip()
        if username and user_id:
            return Result(
                success=False,
                error="Provide either --username or --user_id, not both.",
            )
        if not username and not user_id:
            return Result(
                success=False,
                error="Option 'username' or 'user_id' is required.",
            )

        if user_id:
            if not user_id.isdigit():
                return Result(success=False, error="Roblox user ID must be numeric.")
        else:
            try:
                with HttpClient() as client:
                    response = client.post_json(
                        USERNAME_API,
                        {"usernames": [username], "excludeBannedUsers": False},
                        timeout=20,
                        strict=False,
                    )
                resolved = json.loads(response.content).get("data") or []
            except Exception as exc:
                return Result(success=False, error=f"Username lookup failed: {exc}")
            if not resolved:
                return Result(success=False, error=f"Roblox user not found: {username}")
            user_id = str(resolved[0].get("id", ""))
            if not user_id.isdigit():
                return Result(success=False, error="Roblox returned an invalid user ID.")

        profile = _get_json(f"{USERS_API}/{user_id}")
        if not profile or not profile.get("name"):
            return Result(success=False, error=f"No Roblox profile for ID {user_id}.")

        history = _get_json(f"{USERS_API}/{user_id}/username-history")
        groups = _get_json(GROUPS_API.format(user_id=user_id))
        friends = _get_json(f"{FRIENDS_API.format(user_id=user_id)}/friends/count")
        followers = _get_json(f"{FRIENDS_API.format(user_id=user_id)}/followers/count")
        following = _get_json(f"{FRIENDS_API.format(user_id=user_id)}/followings/count")
        thumb = _get_json(THUMB_API.format(user_id=user_id))

        lines = [
            f"Roblox user: {profile.get('name')} ({user_id})",
            f"  Display name: {profile.get('displayName', '-')}",
            f"  Created: {str(profile.get('created', '-'))[:10]}",
            f"  Verified badge: {'yes' if profile.get('hasVerifiedBadge') else 'no'}",
            f"  Banned: {'yes' if profile.get('isBanned') else 'no'}",
        ]
        names = (history or {}).get("data") or []
        previous = [str(item.get("name", "")) for item in names if item.get("name")]
        lines.append(f"  Previous names: {', '.join(previous) if previous else 'none'}")

        counts = []
        for label, payload in (
            ("Friends", friends),
            ("Followers", followers),
            ("Following", following),
        ):
            if payload is not None and "count" in payload:
                counts.append(f"{label}: {payload['count']}")
        if counts:
            lines.append("  " + "  ".join(counts))

        roles = (groups or {}).get("data") or []
        if roles:
            shown = roles[:10]
            lines.append(f"  Groups ({len(roles)}):")
            for entry in shown:
                group = entry.get("group") or {}
                role = entry.get("role") or {}
                lines.append(
                    f"    [{role.get('name', 'Member')}] {group.get('name', '?')} "
                    f"({group.get('memberCount', '?')} members)"
                )
            if len(roles) > len(shown):
                lines.append(f"    ... and {len(roles) - len(shown)} more")
        else:
            lines.append("  Groups: none or unavailable")

        avatar_data = (thumb or {}).get("data") or []
        if avatar_data and avatar_data[0].get("imageUrl"):
            lines.append(f"  Avatar: {avatar_data[0]['imageUrl']}")
        lines.append("  Source: Roblox public web APIs (no cookie required).")
        return Result(success=True, data={"result": "\n".join(lines)})
