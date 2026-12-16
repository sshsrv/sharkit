from __future__ import annotations

import json
import socket

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

PSBDMP_HOST = "psbdmp.ws"
SERVICE_DOWN = (
    f"{PSBDMP_HOST} does not resolve any more: the Pastebin DMP service appears "
    "to be offline. No public successor API exists yet; try leak_check or "
    "xposed_or_not for breach data."
)


class PSBDMPTool(Tool):
    metadata = ToolMetadata(
        name="psbdmp",
        description="Search pastes on Pastebin DMP",
        category="osint.recon.leaks",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#1ABC9C",
        examples=["sharkit run psbdmp --query example"],
        tags=["paste", "leak", "pastebin", "dump"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Search query (email, domain, username, etc.)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        query = context.options.get("query") or ""
        if not query:
            return Result(success=False, error="Option 'query' is required.")

        # Fail fast with a clear message while the service is down; this also
        # keeps working unchanged if the domain ever comes back.
        try:
            socket.getaddrinfo(PSBDMP_HOST, 443)
        except socket.gaierror:
            return Result(success=False, error=SERVICE_DOWN)

        url = f"https://{PSBDMP_HOST}/api/v3/search/{query}"
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except json.JSONDecodeError:
            return Result(success=False, error="Invalid JSON response from API.")

        error = data.get("error")
        if error:
            return Result(success=False, error=f"API error: {error}")

        pastes = data.get("data", [])

        lines: list[str] = []
        lines.append(f"Query: {query}")
        lines.append(f"Pastes found: {len(pastes)}")

        if pastes:
            lines.append("\n--- Pastes ---")
            for paste in pastes:
                paste_id = paste.get("id", "Unknown")
                title = paste.get("title", "Untitled")
                url_paste = paste.get("url", f"https://psbdmp.ws/{paste_id}")
                lines.append(f"  {title}")
                lines.append(f"    URL: {url_paste}")

        result_text = "\n".join(lines)
        return Result(success=True, data={"result": result_text})
