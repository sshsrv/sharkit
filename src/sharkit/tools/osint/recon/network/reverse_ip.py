from __future__ import annotations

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

# HackerTarget's keyless free tier: plain-text "hostname,ip" lines, or a
# short "error ..." sentence when the tier is exhausted.
REVERSE_IP_API = "https://api.hackertarget.com/reverseiplookup/?q="

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class ReverseIPTool(Tool):
    metadata = ToolMetadata(
        name="reverse_ip",
        description="Find hostnames resolving to an IP",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=["sharkit run reverse_ip --ip 1.1.1.1"],
        tags=["reverse-ip", "domains", "dns", "hosting"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "ip": OptionDefinition(
                name="ip",
                description="IP address to look up",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        ip = (context.options.get("ip") or "").strip()
        if not ip:
            return Result(success=False, error="Option 'ip' is required.")
        if not IPV4_RE.match(ip) or any(int(o) > 255 for o in ip.split(".")):
            return Result(
                success=False,
                error="Expected a dotted IPv4 address (e.g. 93.184.216.34).",
            )

        url = f"{REVERSE_IP_API}{quote(ip, safe='')}"
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        body = resp.content.decode("utf-8", "replace").strip()
        if resp.status_code != 200:
            return Result(
                success=False,
                error=f"HackerTarget returned HTTP {resp.status_code}.",
            )
        if body.lower().startswith("error"):
            detail = body.split("\n", 1)[0]
            return Result(
                success=False,
                error=(
                    f"HackerTarget: {detail} (the keyless tier is "
                    "rate-limited; try again later)."
                ),
            )

        hostnames: list[str] = []
        seen: set[str] = set()
        for line in body.splitlines():
            line = line.strip()
            if not line:
                continue
            # Plain "hostname" lines and "hostname,ip" lines both occur.
            host = line.split(",", 1)[0].strip().lower().rstrip(".")
            if host and host not in seen:
                seen.add(host)
                hostnames.append(host)

        if not hostnames:
            return Result(
                success=True,
                data={
                    "result": f"No hostnames found for {ip}.",
                    "count": 0,
                    "hostnames": [],
                },
            )

        hostnames.sort()
        lines = [
            f"Hostnames for {ip} (HackerTarget):",
            f"  Found {len(hostnames)} hostname(s):",
        ]
        lines.extend(f"    {host}" for host in hostnames)
        lines.append("")
        lines.append(
            "  Source: HackerTarget's keyless free tier (rate-limited; "
            "aggregates passive DNS and shared resolver data)."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "count": len(hostnames),
                "hostnames": hostnames,
            },
        )
