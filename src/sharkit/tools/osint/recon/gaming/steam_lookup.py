from __future__ import annotations

import re
from urllib.parse import quote
from xml.etree import ElementTree

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

STEAM_PROFILE_API = "https://steamcommunity.com/id/{value}?xml=1"
STEAM_PROFILE_ID_API = "https://steamcommunity.com/profiles/{value}?xml=1"
STEAM_ID64_OFFSET = 76561197960265728


def _text(node: ElementTree.Element | None, tag: str) -> str:
    found = node.find(tag) if node is not None else None
    return (found.text or "").strip() if found is not None else ""


def _steam_id64_to_friends(value: str) -> str:
    try:
        numeric = int(value)
    except ValueError:
        return ""
    if numeric < STEAM_ID64_OFFSET:
        return ""
    return str(numeric - STEAM_ID64_OFFSET)


class SteamLookupTool(Tool):
    metadata = ToolMetadata(
        name="steam_lookup",
        description="Look up a public Steam profile by vanity or ID",
        category="osint.recon.gaming",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#1B2838",
        examples=["sharkit run steam_lookup --account valvesoftware"],
        tags=["steam", "gaming", "profile", "steamid"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "account": OptionDefinition(
                name="account",
                description="Steam vanity URL or 17-digit SteamID64",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        account = (context.options.get("account") or "").strip()
        if not account:
            return Result(success=False, error="Option 'account' is required.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{2,64}|\d{17}", account):
            return Result(
                success=False,
                error="Account must be a Steam vanity URL or a 17-digit SteamID64.",
            )

        url_template = (
            STEAM_PROFILE_ID_API if account.isdigit() else STEAM_PROFILE_API
        )
        url = url_template.format(value=quote(account, safe=""))
        try:
            with HttpClient() as client:
                response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"Steam profile not found (HTTP {response.status_code}).",
            )

        try:
            root = ElementTree.fromstring(response.content)
        except ElementTree.ParseError:
            return Result(success=False, error="Failed to parse Steam XML response.")

        steam64 = _text(root, "steamID64")
        steam_id = _text(root, "steamID")
        if not steam64:
            return Result(success=False, error="Steam response has no steamID64.")

        lines = [
            f"Steam profile: {steam_id or '-'} ({steam64})",
            f"  Privacy: {_text(root, 'privacyState') or '-'}",
            f"  Online state: {_text(root, 'onlineState') or '-'}",
            f"  Created: {_text(root, 'memberSince') or '-'}",
            f"  Location: {_text(root, 'locationCountry') or '-'}",
            f"  SteamID32: {_steam_id64_to_friends(steam64) or '-'}",
        ]
        avatar = _text(root, "avatarFull") or _text(root, "avatarMedium")
        if avatar:
            lines.append(f"  Avatar: {avatar}")
        groups = root.find("groups")
        group_names = [
            (group.text or "").strip()
            for group in groups.findall("group")
            if group is not None and (group.text or "").strip()
        ] if groups is not None else []
        if group_names:
            lines.append(f"  Groups: {', '.join(group_names[:10])}")
        lines.append("  Source: Steam community public XML (no API key).")
        return Result(success=True, data={"result": "\n".join(lines)})
