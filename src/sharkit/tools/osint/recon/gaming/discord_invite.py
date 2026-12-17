from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

DISCORD_API = "https://discord.com/api/v9/invites/{code}?with_counts=true"
FALLBACK_API = "https://discordlookup.net/api/tools/invite?code={code}"
_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _invite_code(raw: str) -> str:
    value = raw.strip()
    if "/" in value:
        value = value.rstrip("/").rsplit("/", 1)[-1]
    return value.split("?", 1)[0]


def _fetch(url: str) -> dict[str, Any] | None:
    try:
        with HttpClient() as client:
            response = client.get(url, timeout=20, strict=False)
    except Exception:
        return None
    if response.status_code != 200:
        return None
    try:
        payload = json.loads(response.content)
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


class DiscordInviteTool(Tool):
    metadata = ToolMetadata(
        name="discord_invite",
        description="Resolve a Discord invite to its public server",
        category="osint.recon.gaming",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#5865F2",
        examples=["sharkit run discord_invite --code discord-api"],
        tags=["discord", "invite", "server", "lookup"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "code": OptionDefinition(
                name="code",
                description="Invite code or full discord.gg / discord.com/invite URL",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("code") or ""
        code = _invite_code(raw)
        if not code or not _CODE_RE.fullmatch(code):
            return Result(success=False, error="Invalid Discord invite code or URL.")

        safe = quote(code, safe="")
        invite = _fetch(DISCORD_API.format(code=safe))
        used = "Discord public invite endpoint"
        if not invite or not isinstance(invite.get("guild"), dict):
            invite = _fetch(FALLBACK_API.format(code=safe))
            used = "public invite lookup fallback"
        if not invite or not isinstance(invite.get("guild"), dict):
            return Result(
                success=False,
                error=f"No public invite found for {code!r} (expired or invalid).",
            )

        guild = invite["guild"]
        channel = invite.get("channel") or {}
        lines = [
            f"Discord invite: {code}",
            f"  Server: {guild.get('name', '?')} ({guild.get('id', '?')})",
            f"  Members: {invite.get('approximate_member_count', '?')}",
            f"  Online: {invite.get('approximate_presence_count', '?')}",
            f"  Channel: {channel.get('name', '-') if isinstance(channel, dict) else '-'}",
            f"  Verification level: {guild.get('verification_level', '-')}",
        ]
        vanity = guild.get("vanity_url_code")
        if vanity:
            lines.append(f"  Vanity URL: https://discord.gg/{vanity}")
        icon = guild.get("icon")
        if icon:
            ext = "gif" if str(icon).startswith("a_") else "png"
            lines.append(
                f"  Icon: https://cdn.discordapp.com/icons/{guild.get('id')}/{icon}.{ext}"
            )
        features = guild.get("features")
        if isinstance(features, list) and features:
            lines.append(f"  Features: {', '.join(str(f) for f in features[:6])}")
        if invite.get("expires_at"):
            lines.append(f"  Expires: {invite['expires_at']}")
        lines.append(f"  Source: {used} (no token).")
        return Result(success=True, data={"result": "\n".join(lines)})
