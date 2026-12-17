from __future__ import annotations

import html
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

TELEGRAM_URL = "https://t.me/{username}"
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{4,32}$")


def _meta_tags(page: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for match in re.finditer(r"<meta\b[^>]*>", page, re.IGNORECASE):
        tag = match.group(0)
        key_match = re.search(
            r"(?:property|name)\s*=\s*[\"']([^\"']+)[\"']", tag, re.IGNORECASE
        )
        content_match = re.search(
            r"content\s*=\s*[\"']([^\"']*)[\"']", tag, re.IGNORECASE
        )
        if key_match and content_match:
            tags[key_match.group(1).lower()] = html.unescape(content_match.group(1))
    return tags


class TelegramProfileTool(Tool):
    metadata = ToolMetadata(
        name="telegram_profile",
        description="Read public Telegram profile metadata from t.me",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#229ED9",
        examples=["sharkit run telegram_profile --username telegram"],
        tags=["telegram", "profile", "username", "social"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Public Telegram username (without @)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip().lstrip("@")
        if not username:
            return Result(success=False, error="Option 'username' is required.")
        if not _USERNAME_RE.fullmatch(username):
            return Result(
                success=False,
                error="Telegram username must be 4-32 letters, digits or underscores.",
            )

        url = TELEGRAM_URL.format(username=quote(username, safe=""))
        try:
            with HttpClient() as client:
                response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"Telegram profile not found (HTTP {response.status_code}).",
            )

        page = response.content.decode("utf-8", errors="replace")
        tags = _meta_tags(page)
        title = tags.get("og:title", "")
        description = tags.get("og:description", "")
        image = tags.get("og:image", "")
        if not any((title, description, image)):
            return Result(
                success=False,
                error="t.me page has no public Open Graph profile data.",
            )

        lines = [
            f"Telegram profile: @{username}",
            f"  Title: {title or '-'}",
            f"  Description: {description.replace(chr(10), ' ') if description else '-'}",
        ]
        if image:
            lines.append(f"  Image: {image}")
        lines.append(f"  URL: {url}")
        lines.append("  Source: public t.me metadata (no login required).")
        return Result(success=True, data={"result": "\n".join(lines)})
