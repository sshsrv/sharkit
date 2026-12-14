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

# TweetFeed republishes community IOCs (CC0) every 15 minutes; its lookup
# endpoint matches a value exactly over a 365-day window and refangs
# defanged input (hxxp://, [.] ) server-side.
IOC_API = "https://api.tweetfeed.live/v1/ioc/"


class IOCCheckTool(Tool):
    metadata = ToolMetadata(
        name="ioc_check",
        description=(
            "Check an IOC (URL, domain, IP, hash) against community threat "
            "feeds (TweetFeed, CC0)"
        ),
        category="osint.recon.leaks",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E67E22",
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "value": OptionDefinition(
                name="value",
                description=(
                    "Indicator to check: URL, domain, IP or hash "
                    "(defanged input like hxxp:// or [.] is accepted)"
                ),
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        value = (context.options.get("value") or "").strip()
        if not value:
            return Result(success=False, error="Option 'value' is required.")

        url = f"{IOC_API}{quote(value, safe='')}"
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        if resp.status_code == 429:
            return Result(
                success=False,
                error="TweetFeed rate limit reached (429): try again later.",
            )
        if resp.status_code != 200:
            return Result(
                success=False,
                error=f"TweetFeed returned HTTP {resp.status_code}.",
            )
        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(success=False, error="TweetFeed returned a non-JSON response.")
        if not isinstance(data, dict):
            return Result(success=False, error="Unexpected TweetFeed response shape.")

        found = bool(data.get("found"))
        query = str(data.get("query") or value)
        records = [r for r in (data.get("records") or []) if isinstance(r, dict)]
        archive = data.get("archive")
        archive = archive if isinstance(archive, dict) else {}
        archive_records = [
            r for r in (archive.get("records") or []) if isinstance(r, dict)
        ]

        if not found and not archive_records:
            return Result(
                success=True,
                data={
                    "result": (
                        f"{query}: not seen in TweetFeed's IOC feeds "
                        f"(window: {data.get('window', '365d')}). "
                        "Absence is not proof of safety."
                    ),
                    "found": False,
                },
            )

        lines = [f"TweetFeed IOC match for {query}:", ""]
        if found:
            lines.append(f"  Seen in the last {data.get('window', '365d')}:")
        for record in records:
            lines.extend(_record_lines(record))
        if archive_records:
            if found:
                lines.append("")
            lines.append("  Older archive hits (pre-365d):")
            for record in archive_records:
                lines.extend(_record_lines(record))

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "found": found or bool(archive_records),
                "records": len(records) + len(archive_records),
            },
        )


def _record_lines(record: dict[str, object]) -> list[str]:
    rtype = str(record.get("type") or "?")
    value = str(record.get("value") or "?")
    first_seen = str(record.get("first_seen") or "?")
    last_seen = str(record.get("last_seen") or "?")
    count = record.get("count", "?")
    users = record.get("users") or []
    tags = record.get("tags") or []
    out = [
        f"    [{rtype}] {value}",
        f"      first seen {first_seen}, last seen {last_seen}, "
        f"reported {count}x",
    ]
    if isinstance(users, list) and users:
        shown = ", ".join(str(u) for u in users[:5])
        more = f" (+{len(users) - 5} more)" if len(users) > 5 else ""
        out.append(f"      reporters: {shown}{more}")
    if isinstance(tags, list) and tags:
        shown = ", ".join(str(t) for t in tags[:8])
        out.append(f"      tags: {shown}")
    return out
