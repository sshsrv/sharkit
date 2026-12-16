from __future__ import annotations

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

SEARCH_API = "https://urlscan.io/api/v1/search/"
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FIELD_CHOICES = ["auto", "domain", "ip", "url"]


def build_query(raw: str, field: str) -> str:
    """Turn user input into a urlscan search expression."""
    value = raw.strip()
    if field == "auto":
        if value.startswith(("http://", "https://")):
            field = "url"
        elif IPV4_RE.match(value) or ":" in value:
            field = "ip"
        else:
            field = "domain"
    if field == "ip":
        return f"ip:{value}"
    if field == "url":
        return f"task.url:{value}"
    return f"domain:{value}"


class UrlscanSearchTool(Tool):
    metadata = ToolMetadata(
        name="urlscan_search",
        description="Search past urlscan.io scans",
        category="osint.recon.web",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#7F8C8D",
        examples=["sharkit run urlscan_search --query example"],
        tags=["urlscan", "web", "scan", "reputation"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Domain, IP or URL to search (auto-detected)",
                required=True,
            ),
            "field": OptionDefinition(
                name="field",
                description="What the query refers to",
                required=False,
                default="auto",
                choices=FIELD_CHOICES,
            ),
            "size": OptionDefinition(
                name="size",
                description="Number of scans to return (1-100)",
                required=False,
                default="10",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("query") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'query' is required.")
        field = context.options.get("field") or "auto"
        try:
            size = int(context.options.get("size") or "10")
        except ValueError:
            size = 10
        size = max(1, min(size, 100))

        search = build_query(raw, field)
        url = f"{SEARCH_API}?q={quote(search, safe=':')}&size={size}"

        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        if resp.status_code == 429:
            return Result(
                success=False,
                error="urlscan.io rate limit reached (429): try again later.",
            )
        if resp.status_code != 200:
            return Result(
                success=False,
                error=f"urlscan.io returned HTTP {resp.status_code} for {search}.",
            )
        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error="urlscan.io returned a non-JSON response.",
            )

        results = data.get("results") or []
        total = data.get("total", len(results))
        if not results:
            return Result(
                success=True,
                data={
                    "result": f"No urlscan.io scans found for {search} "
                    f"(total reported: {total}).",
                    "total": total,
                    "count": 0,
                },
            )

        lines = [
            f"urlscan.io scans for {search} "
            f"(showing {len(results)} of {total} reported):",
            "",
        ]
        entries: list[dict[str, object]] = []
        for item in results:
            if not isinstance(item, dict):
                continue
            task = item.get("task") or {}
            page = item.get("page") or {}
            verdicts = item.get("verdicts") or {}
            overall = verdicts.get("overall") or {}
            task = task if isinstance(task, dict) else {}
            page = page if isinstance(page, dict) else {}
            overall = overall if isinstance(overall, dict) else {}

            uuid = str(item.get("_id") or "")
            when = str(task.get("time") or "?")
            page_url = str(page.get("url") or task.get("url") or "?")
            score = overall.get("score")
            malicious = overall.get("malicious")
            if malicious is True:
                verdict = f"malicious (score {score})"
            elif score:
                verdict = f"score {score}"
            else:
                verdict = "no verdict"

            lines.append(f"  {when}  [{verdict}]")
            lines.append(f"    {page_url}")
            if uuid:
                lines.append(
                    f"    result: https://urlscan.io/result/{uuid}/  "
                    f"screenshot: https://urlscan.io/screenshots/{uuid}.png"
                )
            entries.append(
                {
                    "time": when,
                    "url": page_url,
                    "verdict": verdict,
                    "uuid": uuid,
                }
            )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "total": total,
                "count": len(entries),
                "scans": entries,
            },
        )
