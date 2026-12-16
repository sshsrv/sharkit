from __future__ import annotations

import json
import time

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

NOMINATIM_URL = "https://nominatim.openstreetmap.org/reverse"
# Nominatim's usage policy allows at most 1 request per second per client.
MIN_REQUEST_INTERVAL = 1.0
_last_request_at = 0.0

ADDRESS_KEYS = (
    ("continent", "Continent"),
    ("country", "Country"),
    ("state", "State"),
    ("county", "County"),
    ("city", "City"),
    ("town", "Town"),
    ("village", "Village"),
    ("suburb", "Suburb"),
    ("road", "Road"),
    ("house_number", "House number"),
    ("postcode", "Postcode"),
)


def _rate_limit() -> None:
    global _last_request_at
    wait = MIN_REQUEST_INTERVAL - (time.monotonic() - _last_request_at)
    if wait > 0:
        time.sleep(wait)
    _last_request_at = time.monotonic()


class GeoReverseTool(Tool):
    metadata = ToolMetadata(
        name="geo_reverse",
        description=(
            "Reverse geocode coords (Nominatim)"
        ),
        category="geoint.recon.geo",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=["sharkit run geo_reverse --lat 40.4168 --lon -3.7038"],
        tags=["reverse-geocode", "coordinates", "address", "location"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "lat": OptionDefinition(
                name="lat",
                description="Latitude (-90..90)",
                required=True,
            ),
            "lon": OptionDefinition(
                name="lon",
                description="Longitude (-180..180)",
                required=True,
            ),
            "lang": OptionDefinition(
                name="lang",
                description="Language for the returned address (e.g. en, es)",
                required=False,
                default="en",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw_lat = (context.options.get("lat") or "").strip()
        raw_lon = (context.options.get("lon") or "").strip()
        try:
            lat = float(raw_lat)
            lon = float(raw_lon)
        except ValueError:
            return Result(success=False, error="lat/lon must be decimal numbers.")
        if not -90 <= lat <= 90:
            return Result(success=False, error=f"latitude {lat} is out of range [-90, 90].")
        if not -180 <= lon <= 180:
            return Result(success=False, error=f"longitude {lon} is out of range [-180, 180].")

        lang = (context.options.get("lang") or "en").strip() or "en"
        url = (
            f"{NOMINATIM_URL}?lat={lat}&lon={lon}"
            f"&format=jsonv2&accept-language={lang}&zoom=18"
        )

        _rate_limit()
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        if resp.status_code != 200:
            return Result(
                success=False,
                error=f"Nominatim returned HTTP {resp.status_code} (retry in a second).",
            )
        try:
            payload = json.loads(resp.content)
        except Exception:
            return Result(success=False, error="Nominatim returned a non-JSON response.")
        if not isinstance(payload, dict) or payload.get("error"):
            message = str(payload.get("message") if isinstance(payload, dict) else payload)
            return Result(
                success=False,
                error=f"Nominatim could not geocode this point: {message or 'unknown error'}",
            )

        address = payload.get("address") or {}
        display = str(payload.get("display_name") or "")

        lines: list[str] = []
        lines.append(f"Reverse geocode: {lat}, {lon}")
        if display:
            lines.append(f"  Address:   {display}")
        category = payload.get("category")
        kind = payload.get("type")
        if category or kind:
            lines.append(f"  Place:     {category or '?'}/{kind or '?'}")

        found = [
            (label, address[key]) for key, label in ADDRESS_KEYS if address.get(key)
        ]
        if found:
            lines.append("  Components:")
            lines.extend(f"    {label}: {value}" for label, value in found)

        bbox = payload.get("boundingbox") or []
        if isinstance(bbox, list) and len(bbox) == 4:
            lines.append(
                f"  BBox:      {bbox[0]}, {bbox[2]} .. {bbox[1]}, {bbox[3]} "
                "(S, W .. N, E)"
            )
        if payload.get("osm_type") and payload.get("osm_id"):
            lines.append(
                f"  OSM:       {payload['osm_type']}/{payload['osm_id']}"
            )

        lines.append("")
        lines.append(
            "Note: approximate (Nominatim interpolates house numbers); "
            "data (c) OpenStreetMap contributors, ODbL."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "display_name": display,
                "country": address.get("country", ""),
                "category": payload.get("category", ""),
                "type": payload.get("type", ""),
            },
        )
