from __future__ import annotations

import json
import re
from html.parser import HTMLParser

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

CDX_API = "https://web.archive.org/cdx/search/cdx"
SNAPSHOT_RE = re.compile(r"^\d{4,14}$")
MAX_FETCH_BYTES = 10 * 1024 * 1024

_SKIP_TAGS = {"script", "style", "noscript", "svg", "template", "head"}
_BLOCK_TAGS = {
    "p",
    "div",
    "br",
    "li",
    "tr",
    "section",
    "article",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
    "pre",
    "table",
    "ul",
    "ol",
}


class _TextExtractor(HTMLParser):
    """Collect visible text (and the title) while dropping noise tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self.chunks: list[str] = []
        self.title = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag in _BLOCK_TAGS:
            self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS:
            if self._skip_depth:
                self._skip_depth -= 1
            return
        if tag == "title":
            self._in_title = False
        elif tag in _BLOCK_TAGS:
            self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
            return
        if not self._skip_depth:
            self.chunks.append(data)


def html_to_text(html: str) -> tuple[str, str]:
    """Return (title, visible text) from an HTML document."""
    extractor = _TextExtractor()
    try:
        extractor.feed(html)
        extractor.close()
    except Exception:
        # Malformed markup: keep whatever was collected before the error.
        pass
    text = "".join(extractor.chunks)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return extractor.title.strip(), text.strip()


class WaybackContentTool(Tool):
    metadata = ToolMetadata(
        name="wayback_content",
        description=(
            "Read archived page text"
        ),
        category="osint.recon.web",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E67E22",
        examples=[
            "sharkit run wayback_content --url https://example.com",
            "sharkit run wayback_content --url https://example.com --max-chars 2000",
        ],
        tags=["wayback", "archive", "content", "snapshots"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "url": OptionDefinition(
                name="url",
                description="URL whose archived content to fetch",
                required=True,
            ),
            "timestamp": OptionDefinition(
                name="timestamp",
                description=(
                    "Snapshot timestamp (YYYYMMDDhhmmss; latest if omitted)"
                ),
                required=False,
            ),
            "max_chars": OptionDefinition(
                name="max_chars",
                description="Max characters of extracted text to return",
                required=False,
                default="4000",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        url = (context.options.get("url") or "").strip()
        if not url:
            return Result(success=False, error="Option 'url' is required.")
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        timestamp = (context.options.get("timestamp") or "").strip()
        if timestamp and not SNAPSHOT_RE.match(timestamp):
            return Result(
                success=False,
                error="Invalid --timestamp: use YYYYMMDDhhmmss (or a prefix).",
            )

        try:
            max_chars = int((context.options.get("max_chars") or "4000").strip())
        except ValueError:
            max_chars = 4000
        max_chars = max(200, min(max_chars, 50_000))

        with HttpClient() as client:
            if not timestamp:
                cdx = (
                    f"{CDX_API}?url={url}&output=json"
                    "&fl=timestamp,mimetype&filter=statuscode:200&limit=-1"
                )
                try:
                    resp = client.get(cdx, timeout=60, strict=False)
                except Exception as exc:
                    return Result(success=False, error=f"Request failed: {exc}")
                if resp.status_code != 200:
                    return Result(
                        success=False,
                        error=f"CDX API returned HTTP {resp.status_code}.",
                    )
                try:
                    rows = json.loads(resp.content)
                except Exception:
                    return Result(
                        success=False,
                        error="CDX API returned a non-JSON response (retry later).",
                    )
                if not isinstance(rows, list) or len(rows) < 2:
                    return Result(
                        success=True,
                        data={
                            "result": (
                                f"No successful (HTTP 200) snapshot found for {url}; "
                                "try wayback_check to list every capture."
                            ),
                            "timestamp": "",
                            "chars": 0,
                        },
                    )
                header, last = rows[0], rows[-1]
                timestamp = str(last[header.index("timestamp")])
                mimetype = str(last[header.index("mimetype")])
                if mimetype and not mimetype.startswith(("text/", "application/xhtml")):
                    return Result(
                        success=True,
                        data={
                            "result": (
                                f"Latest snapshot {timestamp} is a {mimetype} "
                                "capture, not HTML — no text to extract."
                            ),
                            "timestamp": timestamp,
                            "mimetype": mimetype,
                            "chars": 0,
                        },
                    )

            snapshot_url = f"https://web.archive.org/web/{timestamp}id_/{url}"
            try:
                page = client.get(snapshot_url, timeout=90, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        if page.status_code in (404, 410):
            return Result(
                success=False,
                error=f"Wayback Machine has no snapshot at {timestamp} for this URL.",
            )
        if page.status_code != 200:
            return Result(
                success=False,
                error=f"web.archive.org returned HTTP {page.status_code}.",
            )
        if len(page.content) > MAX_FETCH_BYTES:
            return Result(
                success=False,
                error=f"Snapshot too large (> {MAX_FETCH_BYTES} bytes).",
            )

        content_type = str(page.headers.get("content-type", "")).lower()
        if content_type and not content_type.startswith(
            ("text/html", "text/plain", "application/xhtml", "application/xml", "text/")
        ):
            return Result(
                success=True,
                data={
                    "result": (
                        f"Snapshot {timestamp} is a {content_type} resource — "
                        "no HTML text to extract."
                    ),
                    "timestamp": timestamp,
                    "mimetype": content_type,
                    "chars": 0,
                },
            )

        charset = "utf-8"
        match = re.search(r"charset=([\w-]+)", content_type)
        if match:
            charset = match.group(1)
        try:
            html = page.content.decode(charset, errors="replace")
        except LookupError:
            html = page.content.decode("utf-8", errors="replace")

        title, text = html_to_text(html)
        if not text:
            return Result(
                success=True,
                data={
                    "result": (
                        f"Snapshot {timestamp} fetched but no visible text "
                        "(empty or script-only page)."
                    ),
                    "timestamp": timestamp,
                    "title": title,
                    "chars": 0,
                },
            )

        truncated = len(text) > max_chars
        shown = text[:max_chars]

        lines = [f"Archived content of {url}"]
        lines.append(f"  Snapshot: {timestamp}")
        if title:
            lines.append(f"  Title:    {title}")
        lines.append(f"  Text:     {len(text)} chars" + (" (truncated)" if truncated else ""))
        lines.append("")
        lines.append(shown)
        if truncated:
            lines.append("")
            lines.append(f"... {len(text) - max_chars} more chars (raise --max_chars)")

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "timestamp": timestamp,
                "title": title,
                "chars": len(text),
                "truncated": truncated,
            },
        )
