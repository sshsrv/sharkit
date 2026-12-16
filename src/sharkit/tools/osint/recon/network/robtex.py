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

ROBTEX_API = "https://freeapi.robtex.com/ipquery"


class RobtexTool(Tool):
    metadata = ToolMetadata(
        name="robtex",
        description="Query Robtex passive DNS",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        examples=["sharkit run robtex --ip 1.1.1.1"],
        tags=["dns", "passive-dns", "routing", "ip"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "ip": OptionDefinition(
                name="ip",
                description="IP address to query",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        ip = context.options.get("ip") or ""
        if not ip:
            return Result(success=False, error="Option 'ip' is required.")

        url = f"{ROBTEX_API}/{ip}"

        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error=f"Failed to parse response (status {resp.status_code})",
            )

        if "error" in data:
            return Result(success=False, error=data["error"])

        # Missing fields come back as "?" or empty: omit them instead of
        # printing a placeholder line.
        bgproute = data.get("bgproute") or ""
        asn = data.get("as") or ""
        whoisdesc = data.get("whoisdesc") or ""
        name = data.get("name") or ""
        country = data.get("country") or ""
        reverse = data.get("reverse") or []

        lines: list[str] = []
        lines.append(f"Robtex info for {ip}:")

        if asn:
            if whoisdesc:
                lines.append(f"  AS: AS{asn} ({whoisdesc})")
            else:
                lines.append(f"  AS: AS{asn}")
        if bgproute:
            lines.append(f"  Route: {bgproute}")
        if country:
            lines.append(f"  Country: {country}")
        if name:
            lines.append(f"  Name: {name}")

        if reverse:
            lines.append("  Passive DNS:")
            for entry in reverse:
                lines.append(f"    - {entry}")

        if len(lines) == 1:
            lines.append("  No data returned for this IP.")

        result_text = "\n".join(lines)
        return Result(
            success=True,
            data={
                "result": result_text,
                "asn": str(asn),
                "route": str(bgproute),
                "country": str(country),
            },
        )
