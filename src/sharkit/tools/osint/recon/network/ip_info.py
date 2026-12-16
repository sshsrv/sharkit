from __future__ import annotations

import json
import os
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

IPINFO_API = "https://ipinfo.io"
IPWHO_API = "https://ipwho.is"


def _ipwho_lookup(ip: str) -> dict[str, object] | None:
    """Keyless HTTPS fallback (ipwho.is), normalized to ipinfo.io's fields.

    Returns None when the fallback cannot answer, so the caller can keep
    the original error message.
    """
    target = ip.strip()
    url = f"{IPWHO_API}/" if target.lower() == "me" else f"{IPWHO_API}/{quote(target, safe='')}"
    try:
        with HttpClient() as client:
            resp = client.get(url, timeout=20, strict=False)
    except Exception:
        return None
    if resp.status_code != 200:
        return None
    try:
        payload = json.loads(resp.content)
    except Exception:
        return None
    if not isinstance(payload, dict) or payload.get("success") is False:
        return None
    connection = payload.get("connection") or {}
    timezone = payload.get("timezone") or {}
    if not isinstance(connection, dict):
        connection = {}
    if not isinstance(timezone, dict):
        timezone = {}
    return {
        "ip": payload.get("ip", "?"),
        "city": payload.get("city", "?"),
        "region": payload.get("region", "?"),
        "country": payload.get("country", "?"),
        "loc": f"{payload.get('latitude', '?')},{payload.get('longitude', '?')}",
        "org": connection.get("org") or connection.get("isp") or "?",
        "timezone": timezone.get("id", "?"),
        "postal": "-",
        "hostname": connection.get("domain") or "-",
    }


class IPInfoTool(Tool):
    metadata = ToolMetadata(
        name="ip_info",
        description="IP geolocation (ipinfo.io)",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#3498DB",
        examples=["sharkit run ip_info --ip 1.1.1.1", "sharkit run ip_info --ip me"],
        tags=["geoip", "asn", "location", "ip"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "ip": OptionDefinition(
                name="ip",
                description="IP address to look up (use 'me' for your own IP)",
                required=True,
            ),
            "token": OptionDefinition(
                name="token",
                description=(
                    "ipinfo.io token (or IPINFO_TOKEN env var)"
                ),
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        ip = context.options.get("ip") or ""
        if not ip:
            return Result(success=False, error="Option 'ip' is required.")

        # ipinfo.io serves the caller's own address on /json (the /me path is
        # a token-only API and answers 404 without one).
        url = (
            f"{IPINFO_API}/json"
            if ip.strip().lower() == "me"
            else f"{IPINFO_API}/{quote(ip, safe='')}/json"
        )

        token = (context.options.get("token") or "").strip() or os.environ.get(
            "IPINFO_TOKEN", ""
        ).strip()
        headers = {"Authorization": f"Bearer {token}"} if token else None

        primary_error = ""
        data: dict[str, object] | None = None

        with HttpClient(headers=headers) as client:
            try:
                # 429 and errors are handled below with readable messages.
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                primary_error = f"Request failed: {exc}"
                resp = None

        if resp is not None:
            if resp.status_code == 429:
                primary_error = (
                    "ipinfo.io rate limit reached (429): pass --token or set "
                    "IPINFO_TOKEN (free at ipinfo.io), or try again later."
                )
            elif resp.status_code != 200:
                primary_error = (
                    f"ipinfo.io returned HTTP {resp.status_code} for {ip}."
                )
            else:
                try:
                    parsed: object = json.loads(resp.content)
                except Exception:
                    parsed = None
                    primary_error = (
                        f"Failed to parse response (status {resp.status_code})"
                    )
                if isinstance(parsed, dict) and "error" in parsed:
                    err = parsed["error"]
                    primary_error = (
                        err.get("message", "Unknown error")
                        if isinstance(err, dict)
                        else str(err)
                    )
                elif isinstance(parsed, dict):
                    data = parsed
                elif not primary_error:
                    primary_error = "Unexpected ipinfo.io response shape."

        note = ""
        if data is None:
            # Keyless HTTPS fallback: keeps the tool useful when the free
            # ipinfo.io tier is exhausted and no token is configured.
            fallback = _ipwho_lookup(ip)
            if fallback is None:
                return Result(success=False, error=primary_error or "Lookup failed.")
            data = fallback
            note = f"Note: {primary_error} Showing ipwho.is data instead."

        lines: list[str] = []
        lines.append(f"IP: {data.get('ip', '?')}")
        lines.append(f"City: {data.get('city', '?')}")
        lines.append(f"Region: {data.get('region', '?')}")
        lines.append(f"Country: {data.get('country', '?')}")
        lines.append(f"Location: {data.get('loc', '?')}")
        lines.append(f"Organization: {data.get('org', '?')}")
        lines.append(f"Timezone: {data.get('timezone', '?')}")
        lines.append(f"Postal Code: {data.get('postal', '?')}")
        lines.append(f"Hostname: {data.get('hostname', '?')}")
        if note:
            lines.append("")
            lines.append(note)

        result_text = "\n".join(lines)
        return Result(success=True, data={"result": result_text})
