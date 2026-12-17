from __future__ import annotations

import json
from datetime import UTC, datetime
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

WORKER_URL = "https://discord-lookup.lookupbotdc.workers.dev/search/{id}"
LANYARD_URL = "https://api.lanyard.rest/v1/users/{id}"
DISCORD_EPOCH_MS = 1420070400000


def _fetch_json(url: str, timeout: float) -> dict[str, Any] | None:
    try:
        with HttpClient() as client:
            response = client.get(url, timeout=timeout, strict=False)
    except Exception:
        return None
    if response.status_code != 200:
        return None
    try:
        payload = json.loads(response.content)
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def _created(raw_id: str) -> str:
    try:
        ms = (int(raw_id) >> 22) + DISCORD_EPOCH_MS
        return datetime.fromtimestamp(ms / 1000, tz=UTC).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    except (ValueError, OSError, OverflowError):
        return "unknown"


class DiscordLookupTool(Tool):
    metadata = ToolMetadata(
        name="discord_lookup",
        description="Resolve a Discord ID to public profile data",
        category="osint.recon.gaming",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#5865F2",
        examples=["sharkit run discord_lookup --id 155149108183695360"],
        tags=["discord", "profile", "user", "lookup"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "id": OptionDefinition(
                name="id",
                description="Discord user ID (snowflake)",
                required=True,
            ),
            "source": OptionDefinition(
                name="source",
                description="Lookup source: auto, worker or lanyard",
                required=False,
                default="auto",
                choices=["auto", "worker", "lanyard"],
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw_id = (context.options.get("id") or "").strip()
        if not raw_id:
            return Result(success=False, error="Option 'id' is required.")
        if not raw_id.isdigit() or not 17 <= len(raw_id) <= 20:
            return Result(success=False, error="Discord ID must be 17-20 digits.")

        source = context.options.get("source") or "auto"
        safe_id = quote(raw_id, safe="")
        payload: dict[str, Any] | None = None
        used = ""

        if source in ("auto", "worker"):
            worker = _fetch_json(WORKER_URL.format(id=safe_id), 20)
            if worker and isinstance(worker.get("user"), dict):
                payload = worker
                used = "public Discord lookup (no token)"
        if payload is None and source in ("auto", "lanyard"):
            lanyard = _fetch_json(LANYARD_URL.format(id=safe_id), 20)
            if lanyard and isinstance((lanyard.get("data") or {}).get("discord_user"), dict):
                payload = lanyard
                used = "Lanyard API (no token)"

        if payload is None:
            return Result(
                success=False,
                error=(
                    f"No public profile found for {raw_id} via the requested "
                    "source(s). Discord exposes no username directory."
                ),
            )

        user = payload.get("user") or (payload.get("data") or {}).get("discord_user") or {}
        avatar = user.get("avatar") or ""
        if avatar and isinstance(avatar, str):
            if avatar.startswith("a_"):
                avatar_url = f"https://cdn.discordapp.com/avatars/{raw_id}/{avatar}.gif"
            else:
                avatar_url = f"https://cdn.discordapp.com/avatars/{raw_id}/{avatar}.png"
        else:
            avatar_url = payload.get("avatar_url") or "-"

        display = user.get("global_name") or user.get("display_name") or "-"
        lines = [
            f"Discord user: {user.get('username', '?')} ({raw_id})",
            f"  Display name: {display}",
            f"  Created: {_created(raw_id)}",
            f"  Bot: {'yes' if user.get('bot') else 'no'}",
            f"  Public flags: {user.get('public_flags', 0)}",
            f"  Avatar: {avatar_url}",
        ]
        banner = payload.get("banner_url") or user.get("banner")
        if banner:
            lines.append(f"  Banner: {banner}")
        lines.append(f"  Source: {used}")
        return Result(success=True, data={"result": "\n".join(lines)})
