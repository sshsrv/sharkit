from __future__ import annotations

import json
import time
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)
from sharkit.tools.geoint.recon.geo.geo_calc import haversine

OVERPASS_ENDPOINTS = (
    "https://overpass-api.de/api/interpreter",
    "https://overpass.kumi.systems/api/interpreter",
    "https://overpass.private.coffee/api/interpreter",
)
DEFAULT_TAGS = "amenity,shop,tourism,leisure"
MIN_REQUEST_INTERVAL = 1.0
_last_request_at = 0.0
# Statuses the instances answer with when they are at capacity; Overpass
# itself documents "retry with exponential backoff" for these.
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
BACKOFF_SECONDS = (5, 15)


def _rate_limit() -> None:
    global _last_request_at
    wait = MIN_REQUEST_INTERVAL - (time.monotonic() - _last_request_at)
    if wait > 0:
        time.sleep(wait)
    _last_request_at = time.monotonic()


def build_query(
    lat: float,
    lon: float,
    radius: int,
    filters: tuple[list[str], list[tuple[str, str]]],
    limit: int,
) -> str:
    """Build an Overpass QL query.

    Plain keys are folded into one regex clause per element type: a single
    ``around`` search for four keys is far cheaper than four separate ones
    (30-60s vs 50-100s on the public instances).
    """
    plain_keys, pairs = filters
    around = f"around:{radius},{lat},{lon}"
    clauses: list[str] = []
    if plain_keys:
        key_re = "|".join(plain_keys)
        clauses.append(f'node({around})[~"{key_re}"~".*"];')
        clauses.append(f'way({around})[~"{key_re}"~".*"];')
    for key, value in pairs:
        clauses.append(f'node({around})["{key}"="{value}"];')
        clauses.append(f'way({around})["{key}"="{value}"];')
    body = "".join(clauses)
    return f"[out:json][timeout:60];({body});out center {limit};"


def parse_filters(raw: str) -> tuple[list[str], list[tuple[str, str]]] | None:
    """``amenity`` or ``amenity=restaurant`` entries, comma separated.

    Returns ``(plain_keys, key_value_pairs)`` or ``None`` when a token is
    not a valid OSM key/value (quotes and backslashes would break the query
    literal).
    """
    plain_keys: list[str] = []
    pairs: list[tuple[str, str]] = []

    def valid_key(key: str) -> bool:
        return bool(key) and key.isascii() and key.replace("_", "").isalnum()

    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "=" in token:
            key, value = token.split("=", 1)
            key, value = key.strip(), value.strip()
            if not valid_key(key) or not value:
                return None
            if '"' in value or "\\" in value:
                return None
            pairs.append((key, value))
        else:
            if not valid_key(token):
                return None
            plain_keys.append(token)
    if not plain_keys and not pairs:
        return None
    return plain_keys, pairs


class GeoNearbyTool(Tool):
    metadata = ToolMetadata(
        name="geo_nearby",
        description=(
            "Find nearby OSM POIs (Overpass)"
        ),
        category="geoint.recon.geo",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=["sharkit run geo_nearby --lat 40.4168 --lon -3.7038 --radius 500"],
        tags=["nearby", "places", "radius", "poi"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "lat": OptionDefinition(
                name="lat",
                description="Centre latitude (-90..90)",
                required=True,
            ),
            "lon": OptionDefinition(
                name="lon",
                description="Centre longitude (-180..180)",
                required=True,
            ),
            "radius": OptionDefinition(
                name="radius",
                description="Search radius in metres (1..5000)",
                required=False,
                default="500",
            ),
            "tags": OptionDefinition(
                name="tags",
                description=(
                    "Comma-separated OSM keys or key=value pairs to match "
                    f"(default: {DEFAULT_TAGS})"
                ),
                required=False,
                default=DEFAULT_TAGS,
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Max POIs to return",
                required=False,
                default="20",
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

        try:
            radius = int((context.options.get("radius") or "500").strip())
        except ValueError:
            return Result(success=False, error="radius must be an integer number of metres.")
        if not 1 <= radius <= 5000:
            return Result(success=False, error="radius must be between 1 and 5000 metres.")

        try:
            limit = int((context.options.get("limit") or "20").strip())
        except ValueError:
            limit = 20
        limit = max(1, min(limit, 100))

        tags_raw = context.options.get("tags") or DEFAULT_TAGS
        filters = parse_filters(tags_raw)
        if filters is None:
            return Result(
                success=False,
                error=(
                    "Invalid --tags: use comma-separated OSM keys or key=value "
                    "pairs (e.g. 'amenity' or 'amenity=restaurant')."
                ),
            )

        query = build_query(lat, lon, radius, filters, limit)

        payload: dict[str, object] | None = None
        last_error = ""
        _rate_limit()
        with HttpClient() as client:
            for endpoint in OVERPASS_ENDPOINTS:
                host = endpoint.split("/")[2]
                for attempt in range(len(BACKOFF_SECONDS) + 1):
                    if attempt:
                        time.sleep(BACKOFF_SECONDS[attempt - 1])
                    try:
                        # Dense urban areas take 30-90s for `around` queries.
                        resp = client.post(
                            endpoint, data={"data": query}, timeout=120, strict=False
                        )
                    except Exception as exc:
                        # Timeouts: don't hammer a struggling instance.
                        last_error = f"{host}: {exc}"
                        break
                    if resp.status_code == 200:
                        try:
                            parsed = json.loads(resp.content)
                        except Exception:
                            last_error = f"{host}: non-JSON response"
                            break
                        if isinstance(parsed, dict):
                            payload = parsed
                            break
                        last_error = f"{host}: unexpected response shape"
                        break
                    last_error = f"{host}: HTTP {resp.status_code}"
                    if resp.status_code not in RETRYABLE_STATUS:
                        break  # a 4xx won't improve by waiting
                if payload is not None:
                    break

        if payload is None:
            return Result(
                success=False,
                error=(
                    f"{last_error or 'Overpass lookup failed'} — public "
                    "instances are busy sometimes; the query was retried with "
                    "backoff, try again later or another area."
                ),
            )

        elements = payload.get("elements") or []
        if not isinstance(elements, list):
            return Result(success=False, error="Unexpected Overpass response shape.")

        entries: list[dict[str, Any]] = []
        for element in elements:
            if not isinstance(element, dict):
                continue
            tags = element.get("tags") or {}
            if not isinstance(tags, dict):
                continue
            elat = element.get("lat")
            elon = element.get("lon")
            if elat is None or elon is None:
                center = element.get("center") or {}
                if isinstance(center, dict):
                    elat, elon = center.get("lat"), center.get("lon")
            if not isinstance(elat, (int, float)) or not isinstance(elon, (int, float)):
                continue
            distance = haversine(lat, lon, float(elat), float(elon))
            name = str(tags.get("name") or tags.get("name:en") or "")
            kind = str(
                tags.get("amenity")
                or tags.get("shop")
                or tags.get("tourism")
                or tags.get("leisure")
                or element.get("type")
                or ""
            )
            entries.append(
                {
                    "name": name,
                    "kind": kind,
                    "lat": float(elat),
                    "lon": float(elon),
                    "distance": distance,
                    "osm_type": str(element.get("type", "")),
                    "osm_id": element.get("id"),
                    "tags": {str(k): str(v) for k, v in tags.items()},
                }
            )

        entries.sort(key=lambda item: float(item["distance"]))
        entries = entries[:limit]

        plain_keys, pairs = filters
        filter_labels = [*plain_keys, *(f"{k}={v}" for k, v in pairs)]
        lines: list[str] = []
        lines.append(f"POIs within {radius} m of {lat}, {lon}")
        lines.append(f"  Filters: {', '.join(filter_labels)}")
        if not entries:
            lines.append("  No matching POIs found (try a bigger radius or other tags).")
        for index, entry in enumerate(entries, 1):
            label = str(entry["name"]) or "(unnamed)"
            lines.append(
                f"  {index:2}. {float(entry['distance']):7.0f} m  "
                f"{label} [{entry['kind']}]  "
                f"{entry['lat']:.6f}, {entry['lon']:.6f}"
            )

        lines.append("")
        lines.append(
            "Note: OSM data is crowdsourced and incomplete; distance is "
            "straight-line, (c) OpenStreetMap contributors."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "count": len(entries),
                "poi": entries,
            },
        )
