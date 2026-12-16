from __future__ import annotations

from urllib.parse import urlparse

from sharkit.network.feeds import fetch_feed
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

# OpenPhish's community feed: fresh phishing URLs, republished as plain
# text on GitHub (the original openphish.com/feed.txt redirects there).
OPENPHISH_FEED = (
    "https://raw.githubusercontent.com/openphish/public_feed/"
    "refs/heads/main/feed.txt"
)
FEED_CACHE = "openphish_feed.txt"
FEED_TTL_HOURS = 6.0


def normalize_url(raw: str) -> str:
    """Canonical form used for matching: scheme is dropped because phishing
    feeds list both http and https variants of the same page."""
    value = raw.strip()
    if "://" not in value:
        value = f"http://{value}"
    parsed = urlparse(value)
    path = parsed.path or "/"
    normalized = f"{parsed.netloc.lower()}{path}"
    if parsed.query:
        normalized += f"?{parsed.query}"
    return normalized


class PhishCheckTool(Tool):
    metadata = ToolMetadata(
        name="phish_check",
        description="Check URLs against the OpenPhish feed",
        category="osint.recon.web",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        examples=["sharkit run phish_check --url https://example.com"],
        tags=["phishing", "url", "malicious", "feed"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "url": OptionDefinition(
                name="url",
                description="URL or host to check (e.g. paypal-verify.example/login)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("url") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'url' is required.")

        try:
            feed_bytes = fetch_feed(
                OPENPHISH_FEED, FEED_CACHE, ttl_hours=FEED_TTL_HOURS
            )
        except Exception as exc:
            return Result(
                success=False,
                error=f"Cannot load the OpenPhish feed: {exc}",
            )

        entries = [
            line.strip()
            for line in feed_bytes.decode("utf-8", "replace").splitlines()
            if line.strip()
        ]
        if not entries:
            return Result(
                success=False,
                error="The OpenPhish feed is empty; try again later.",
            )

        target = normalize_url(raw)
        # target is scheme-less ("host/path?query"), so the host is the part
        # before the first slash.
        host = target.split("/", 1)[0].lower()
        host = host.split("@")[-1].split(":")[0]

        exact = [e for e in entries if normalize_url(e) == target]
        same_host = [
            e for e in entries if normalize_url(e).split("/", 1)[0].lower() == host
        ]

        if exact:
            verdict = "listed as phishing"
        elif same_host:
            verdict = "same host seen in the feed (different path)"
        else:
            verdict = "not listed"

        lines = [
            f"OpenPhish check for {raw}:",
            f"  Verdict      : {verdict}",
            f"  Feed size    : {len(entries)} active phishing URLs",
        ]
        shown = (exact or same_host)[:5]
        if shown:
            lines.append("  Matching entries:")
            lines.extend(f"    {entry}" for entry in shown)
            if len(exact or same_host) > 5:
                lines.append(
                    f"    ... {len(exact or same_host) - 5} more"
                )
        lines.append("")
        lines.append(
            "  Source: OpenPhish community feed (public, refreshed every "
            "15 min; cached6h locally). Not listed is not proof of safety."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "found": bool(exact or same_host),
                "exact": bool(exact),
                "feed_size": len(entries),
            },
        )
