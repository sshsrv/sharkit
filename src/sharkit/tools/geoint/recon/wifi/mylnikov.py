from __future__ import annotations

import json
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MYLNIKOV_API = "https://api.mylnikov.org/geolocation/wifi"


class MylnikovTool(Tool):
    metadata = ToolMetadata(
        name="mylnikov",
        description="Geolocate a WiFi BSSID (Mylnikov)",
        category="geoint.recon.wifi",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#9B59B6",
        examples=["sharkit run mylnikov --bssid 00:11:22:33:44:55"],
        tags=["wifi", "bssid", "geolocation", "wireless"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "bssid": OptionDefinition(
                name="bssid",
                description="WiFi BSSID/MAC address (e.g. AA:BB:CC:DD:EE:FF)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        bssid = context.options.get("bssid") or ""
        if not bssid:
            return Result(success=False, error="Option 'bssid' is required.")

        url = f"{MYLNIKOV_API}?bssid={quote(bssid, safe=':')}&format=json"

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

        # The API answers 200 on success; 404 = not in dataset, 400 = bad query.
        status = data.get("result")
        if status == 404:
            return Result(
                success=False,
                error=(
                    f"BSSID {bssid} is not present in the Mylnikov dataset "
                    "(no match)."
                ),
            )
        if status != 200:
            desc = data.get("desc") or data.get("message") or "Unknown error"
            return Result(success=False, error=f"API error: {desc}")

        wifi_data = data.get("data") or {}
        lat = wifi_data.get("lat")
        lon = wifi_data.get("lon")
        wifi_range = wifi_data.get("range")

        if lat is None or lon is None:
            # result 200 with an empty payload means "not in the dataset".
            return Result(
                success=False,
                error=(
                    f"BSSID {bssid} is not present in the Mylnikov dataset "
                    "(no match)."
                ),
            )

        lines: list[str] = []
        lines.append(f"WiFi geolocation for BSSID {bssid}:")
        lines.append(f"  Latitude: {lat}")
        lines.append(f"  Longitude: {lon}")
        if wifi_range is not None:
            lines.append(f"  Range: {wifi_range}m")
        age = wifi_data.get("age")
        if age is not None:
            lines.append(f"  Age: {age}s")
        lines.append("")
        lines.append(
            "  Note: approximate position (~150 m radius), derived from a "
            "crowdsourced DB."
        )
        lines.append(
            "  A match here does not prove who operates this BSSID: MAC "
            "addresses are spoofable and records go stale."
        )

        result_text = "\n".join(lines)
        return Result(
            success=True,
            data={
                "result": result_text,
                "lat": lat,
                "lon": lon,
                "range": wifi_range,
                "approximate": True,
                "matched": True,
            },
        )
