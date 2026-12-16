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

API_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting"
IPWHO_API = "https://ipwho.is"

DISPLAY_FIELDS = [
    ("Country", "country"),
    ("Country Code", "countryCode"),
    ("Region", "regionName"),
    ("Region Code", "region"),
    ("City", "city"),
    ("Zip Code", "zip"),
    ("Latitude", "lat"),
    ("Longitude", "lon"),
    ("Timezone", "timezone"),
    ("ISP", "isp"),
    ("Organization", "org"),
    ("AS", "as"),
    ("Mobile", "mobile"),
    ("Proxy", "proxy"),
    ("Hosting", "hosting"),
]


def _ipwho_data(ip: str) -> dict[str, object] | None:
    """Keyless HTTPS fallback (ipwho.is), mapped onto DISPLAY_FIELDS keys.

    Fields ipwho.is does not carry are omitted so the renderer shows N/A.
    """
    try:
        with HttpClient() as client:
            resp = client.get(
                f"{IPWHO_API}/{quote(ip, safe='')}", timeout=20, strict=False
            )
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

    connection = payload.get("connection")
    timezone = payload.get("timezone")
    connection = connection if isinstance(connection, dict) else {}
    timezone = timezone if isinstance(timezone, dict) else {}
    asn = connection.get("asn")

    mapped: dict[str, object] = {
        "country": payload.get("country"),
        "countryCode": payload.get("country_code"),
        "regionName": payload.get("region"),
        "region": payload.get("region_code"),
        "city": payload.get("city"),
        "lat": payload.get("latitude"),
        "lon": payload.get("longitude"),
        "timezone": timezone.get("id"),
        "isp": connection.get("isp"),
        "org": connection.get("org"),
    }
    if asn:
        mapped["as"] = f"AS{asn} {connection.get('org') or ''}".strip()
    return {k: v for k, v in mapped.items() if v is not None}


class IpGeolocateTool(Tool):
    metadata = ToolMetadata(
        name="ip_geolocate",
        description="Geolocate an IP via ip-api or ipwho.is",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#FF6B35",
        examples=["sharkit run ip_geolocate --ip 1.1.1.1"],
        tags=["geoip", "location", "coordinates", "ip"],
    )

    def __init__(self) -> None:
        self._options = {
            "ip": OptionDefinition(
                name="ip",
                description="Target IP address to geolocate",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        ip = context.options.get("ip") or ""
        if not ip:
            return Result(success=False, error="Option 'ip' is required.")

        url = API_URL.format(ip=ip)
        primary_error = ""
        data: dict[str, object] | None = None

        try:
            with HttpClient() as client:
                response = client.get(url, timeout=30, strict=False)
        except Exception as exc:
            primary_error = f"Request failed: {exc}"
        else:
            try:
                parsed: object = json.loads(response.content)
            except json.JSONDecodeError:
                parsed = None
                primary_error = "Invalid JSON response from ip-api.com."
            if isinstance(parsed, dict) and parsed.get("status") == "success":
                data = parsed
            elif not primary_error:
                message = (
                    parsed.get("message", "Unknown error")
                    if isinstance(parsed, dict)
                    else "unexpected response shape"
                )
                primary_error = f"API error: {message}"

        note = (
            "  Note: sent over plain HTTP — the free ip-api.com tier has no "
            "HTTPS. Nothing personal is transmitted beyond the IP itself."
        )
        if data is None:
            # ip-api.com is rate-limited and HTTP-only; fall back to the
            # keyless HTTPS service so the answer still arrives.
            fallback = _ipwho_data(ip)
            if fallback is None:
                return Result(success=False, error=primary_error or "Lookup failed.")
            data = fallback
            note = (
                f"  Note: ip-api.com failed ({primary_error}); showing "
                "ipwho.is data over HTTPS instead."
            )

        lines = [f"  IP Geolocation Results for {ip}", "  " + "-" * 40]
        for label, key in DISPLAY_FIELDS:
            value = data.get(key, "N/A")
            if isinstance(value, bool):
                value = "Yes" if value else "No"
            lines.append(f"  {label:<16} : {value}")
        lines.append("")
        lines.append(note)

        return Result(success=True, data={"result": "\n".join(lines)})
