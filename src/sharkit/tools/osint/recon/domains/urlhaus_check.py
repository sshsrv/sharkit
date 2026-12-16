from __future__ import annotations

import json
import os

import httpx

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"


def _user_agent() -> str:
    # Resolved on use: importing importlib.metadata for the version costs
    # ~90ms, which ``sharkit run urlhaus_check --help`` should not pay.
    from sharkit import __version__

    return f"sharkit/{__version__}"


class URLhausCheckTool(Tool):
    metadata = ToolMetadata(
        name="urlhaus_check",
        description="Check URLs or hosts against URLhaus",
        category="osint.recon.domains",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        examples=[
            "sharkit run urlhaus_check --query example",
            "sharkit run urlhaus_check --query example --mode host",
        ],
        tags=["malware", "url", "threat-intel", "abuse"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="URL, domain, or tag to search",
                required=True,
            ),
            "mode": OptionDefinition(
                name="mode",
                description="Search mode: url, host, or tag",
                required=False,
                default="url",
                choices=["url", "host", "tag"],
            ),
            "api_key": OptionDefinition(
                name="api_key",
                description=(
                    "URLhaus API key (or URLHAUS_AUTH_KEY env var)"
                ),
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        query = context.options.get("query") or ""
        if not query:
            return Result(success=False, error="Option 'query' is required.")

        mode = context.options.get("mode") or "url"
        endpoints = {
            "url": f"{URLHAUS_API}/url/",
            "host": f"{URLHAUS_API}/host/",
            "tag": f"{URLHAUS_API}/tag/",
        }
        url = endpoints[mode]
        payload = {mode: query}

        # Since 2024 every URLhaus call needs an Abuse.ch Auth-Key; without
        # one the API answers {"error": "Unauthorized"}.
        api_key = (context.options.get("api_key") or "").strip() or os.environ.get(
            "URLHAUS_AUTH_KEY", ""
        ).strip()
        headers = {"User-Agent": _user_agent()}
        if api_key:
            headers["Auth-Key"] = api_key

        client = httpx.Client(
            headers=headers,
            follow_redirects=True,
            timeout=30,
        )
        try:
            resp = client.post(url, data=payload)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        finally:
            client.close()

        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error=f"Failed to parse response (status {resp.status_code})",
            )

        if isinstance(data, dict) and data.get("error"):
            api_error = str(data["error"])
            if api_error.lower() == "unauthorized":
                return Result(
                    success=False,
                    error=(
                        "URLhaus now requires a free Abuse.ch Auth-Key "
                        "(https://urlhaus.abuse.ch/api/): pass --api-key or set "
                        "URLHAUS_AUTH_KEY."
                        + ("" if api_key else " No key is configured.")
                    ),
                )
            return Result(success=False, error=f"URLhaus error: {api_error}")

        if data.get("query_status") == "no_results":
            return Result(success=True, data={"result": "No results found."})

        if data.get("query_status") == "invalid_url":
            return Result(success=False, error="Invalid URL provided.")

        lines: list[str] = []

        if mode == "url":
            for entry in data.get("urls", []):
                lines.append(f"URL: {entry.get('url', '?')}")
                lines.append(f"  Status: {entry.get('url_status', '?')}")
                lines.append(f"  Threat: {entry.get('threat', '?')}")
                lines.append(f"  Tags: {entry.get('tags', [])}")
                lines.append(f"  Date Added: {entry.get('date_added', '?')}")
                lines.append(f"  Reporter: {entry.get('reporter', '?')}")
                lines.append(f"  Larted: {entry.get('larted', '?')}")
                lines.append("")

        elif mode == "host":
            lines.append(f"Host: {data.get('host', query)}")
            lines.append(f"URLs Online: {data.get('urls_online', '?')}")
            lines.append(f"URLs Total: {data.get('urls_total', '?')}")
            urls = data.get("urls", [])
            if urls:
                lines.append("\nRecent URLs:")
                for entry in urls[:20]:
                    lines.append(f"  {entry.get('url', '?')} — {entry.get('url_status', '?')}")
            lines.append("")

        elif mode == "tag":
            tag = data.get("tag", query)
            count = data.get("urls_online", "?")
            lines.append(f"Tag: {tag}")
            lines.append(f"URLs Online: {count}")
            urls = data.get("urls", [])
            if urls:
                lines.append("\nMatching URLs:")
                for entry in urls[:20]:
                    lines.append(f"  {entry.get('url', '?')} — {entry.get('url_status', '?')}")
            lines.append("")

        result_text = "\n".join(lines) if lines else "No data found."
        return Result(success=True, data={"result": result_text})
