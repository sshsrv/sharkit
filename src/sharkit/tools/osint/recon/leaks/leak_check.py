from __future__ import annotations

import json

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

# The public API can list hundreds of sources; keep the report readable.
MAX_SOURCES = 25


class LeakCheckTool(Tool):
    metadata = ToolMetadata(
        name="leak_check",
        description="Check breaches for a target",
        category="osint.recon.leaks",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E67E22",
        examples=["sharkit run leak_check --query example"],
        tags=["breach", "pwned", "password", "database"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Email, SHA256 hash (truncated 24 chars), or username (min 3 chars)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        query = context.options.get("query") or ""
        if not query:
            return Result(success=False, error="Option 'query' is required.")

        if len(query) < 3:
            return Result(
                success=False,
                error="Query must be at least 3 characters long.",
            )

        url = f"https://leakcheck.io/api/public?check={query}"
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except json.JSONDecodeError:
            return Result(success=False, error="Invalid JSON response from API.")

        success = data.get("success")
        if success is False or data.get("error"):
            error_msg = data.get("error", "Unknown error")
            return Result(success=False, error=f"API error: {error_msg}")

        found = data.get("found", 0)
        # The public API reports a global list of exposed data types plus the
        # breach sources (name + date), not one entry per breach.
        fields = data.get("fields") or []
        sources = data.get("sources") or []

        lines: list[str] = []
        lines.append(f"Query: {query}")
        lines.append(f"Breaches found: {found}")

        if fields:
            lines.append("\n--- Exposed data types ---")
            lines.append(f"  {', '.join(str(f) for f in fields)}")

        if sources:
            shown = min(len(sources), MAX_SOURCES)
            lines.append(f"\n--- Sources (showing {shown} of {len(sources)}) ---")
            for source in sources[:MAX_SOURCES]:
                name = source.get("name", "Unknown")
                date = source.get("date") or "Unknown date"
                lines.append(f"  [{date}] {name}")
            if len(sources) > MAX_SOURCES:
                lines.append(f"  ... and {len(sources) - MAX_SOURCES} more")

        if not sources and not fields and not found:
            lines.append("No breach data found for this query.")

        result_text = "\n".join(lines)
        return Result(
            success=True,
            data={
                "result": result_text,
                "found": found,
                "fields": [str(f) for f in fields],
                "sources": len(sources),
            },
        )
