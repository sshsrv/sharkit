from __future__ import annotations

import html
import json
import re
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

_INSTANCE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def _plain(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", value))).strip()


class MastodonLookupTool(Tool):
    metadata = ToolMetadata(
        name="mastodon_lookup",
        description="Look up a public Mastodon account profile",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#6364FF",
        examples=["sharkit run mastodon_lookup --acct Gargron@mastodon.social"],
        tags=["mastodon", "fediverse", "profile", "username"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "acct": OptionDefinition(
                name="acct",
                description="Account to look up (user or user@instance)",
                required=True,
            ),
            "instance": OptionDefinition(
                name="instance",
                description="Instance hostname when acct has no @",
                required=False,
                default="mastodon.social",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("acct") or "").strip().lstrip("@")
        if not raw:
            return Result(success=False, error="Option 'acct' is required.")

        if "@" in raw:
            account, instance = raw.split("@", 1)
        else:
            account = raw
            instance = context.options.get("instance") or "mastodon.social"
        instance = instance.strip().lower()
        if (
            not account
            or not re.fullmatch(r"[A-Za-z0-9_]{1,30}", account)
            or not _INSTANCE_RE.fullmatch(instance)
            or len(instance) > 253
        ):
            return Result(success=False, error="Invalid Mastodon account or instance.")

        url = (
            f"https://{instance}/api/v1/accounts/lookup?acct={quote(account, safe='')}"
        )
        try:
            with HttpClient() as client:
                response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code == 404:
            return Result(success=False, error=f"Mastodon account not found: {raw}")
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"Mastodon lookup failed (HTTP {response.status_code}).",
            )
        try:
            profile = json.loads(response.content)
        except Exception:
            return Result(success=False, error="Failed to parse Mastodon response.")
        if not isinstance(profile, dict) or not profile.get("acct"):
            return Result(success=False, error="Mastodon response has no account.")

        lines = [
            f"Mastodon account: @{profile.get('acct')}",
            f"  Display name: {_plain(profile.get('display_name')) or '-'}",
            f"  Bio: {_plain(profile.get('note')) or '-'}",
            "  Followers: "
            f"{profile.get('followers_count', 0)}  "
            f"Following: {profile.get('following_count', 0)}",
            f"  Posts: {profile.get('statuses_count', 0)}",
            f"  Joined: {str(profile.get('created_at', '-'))[:10]}",
            f"  Bot: {'yes' if profile.get('bot') else 'no'}"
            f"  Locked: {'yes' if profile.get('locked') else 'no'}",
        ]
        if profile.get("url"):
            lines.append(f"  Profile: {profile['url']}")
        fields = profile.get("fields")
        if isinstance(fields, list) and fields:
            shown = []
            for field in fields[:5]:
                if isinstance(field, dict):
                    name = _plain(field.get("name"))
                    value = _plain(field.get("value"))
                    if name or value:
                        shown.append(f"{name}: {value}")
            if shown:
                lines.append("  Fields: " + " | ".join(shown))
        lines.append("  Source: public Mastodon REST API (no authentication).")
        return Result(success=True, data={"result": "\n".join(lines)})
