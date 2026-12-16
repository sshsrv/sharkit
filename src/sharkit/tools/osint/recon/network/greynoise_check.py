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

# GreyNoise's community endpoint is keyless: it answers whether the IP has
# been observed scanning the internet (noise) or belongs to a known benign
# service (RIOT). A "not observed" answer comes back as HTTP 404 with a
# JSON body, which is a result, not an error.
COMMUNITY_API = "https://api.greynoise.io/v3/community/"


class GreyNoiseCheckTool(Tool):
    metadata = ToolMetadata(
        name="greynoise_check",
        description=(
            "Check if an IP is scanning"
        ),
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#8E44AD",
        examples=["sharkit run greynoise_check --ip 1.1.1.1"],
        tags=["greynoise", "scanner", "noise", "threat-intel"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "ip": OptionDefinition(
                name="ip",
                description="IP address to check",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        ip = (context.options.get("ip") or "").strip()
        if not ip:
            return Result(success=False, error="Option 'ip' is required.")

        url = f"{COMMUNITY_API}{ip}"
        with HttpClient() as client:
            try:
                # 404 carries the "not observed" payload, so never raise on it.
                resp = client.get(url, timeout=20, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error=f"GreyNoise returned HTTP {resp.status_code} with a "
                "non-JSON response.",
            )
        if not isinstance(data, dict):
            return Result(success=False, error="Unexpected GreyNoise response shape.")

        if resp.status_code not in (200, 404):
            message = str(data.get("message") or f"HTTP {resp.status_code}")
            return Result(success=False, error=f"GreyNoise error: {message}")

        noise = bool(data.get("noise"))
        riot = bool(data.get("riot"))
        classification = str(data.get("classification") or "unknown")
        last_seen = str(data.get("last_seen") or "never")
        name = str(data.get("name") or "")
        link = str(data.get("link") or f"https://viz.greynoise.io/ip/{ip}")
        message = str(data.get("message") or "")

        lines = [f"GreyNoise community check for {ip}:", ""]
        lines.append(
            f"  Observed scanning : {'yes' if noise else 'no'}"
            + ("" if noise else " (not in the GreyNoise dataset)")
        )
        lines.append(f"  RIOT (benign svc) : {'yes' if riot else 'no'}")
        lines.append(f"  Classification   : {classification}")
        if name and name != "unknown":
            lines.append(f"  Known as         : {name}")
        lines.append(f"  Last seen        : {last_seen}")
        lines.append(f"  Details          : {link}")
        if message and message not in ("Success", "IP not observed scanning the internet."):
            lines.append(f"  Note             : {message}")
        if not noise and not riot:
            lines.append("")
            lines.append(
                "  Not being in GreyNoise means nothing bad either way: many "
                "fresh or quiet scanners are simply not indexed yet."
            )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "noise": noise,
                "riot": riot,
                "classification": classification,
            },
        )
