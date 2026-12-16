from __future__ import annotations

import math

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

# Mean Earth radius (IUGG), metres. Spherical model: sub-0.5% error vs the
# ellipsoid for most distances, which is plenty for reconnaissance work.
EARTH_RADIUS_M = 6371008.8
METRES_PER_DEGREE = 111194.93

ACTIONS = ("haversine", "bearing", "destination", "midpoint", "bbox", "utm")

COMPASS_POINTS = (
    "N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE",
    "S", "SSW", "SW", "WSW", "W", "WNW", "NW", "NNW",
)


def compass(degrees: float) -> str:
    index = int(((degrees % 360) + 11.25) // 22.5) % 16
    return COMPASS_POINTS[index]


def to_radians(lat: float, lon: float) -> tuple[float, float]:
    return math.radians(lat), math.radians(lon)


def haversine(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in metres."""
    phi1, lam1 = to_radians(lat1, lon1)
    phi2, lam2 = to_radians(lat2, lon2)
    dphi = phi2 - phi1
    dlam = lam2 - lam1
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2) ** 2
    return 2 * EARTH_RADIUS_M * math.asin(min(1.0, math.sqrt(a)))


def initial_bearing(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Initial great-circle bearing in degrees (0=N, clockwise)."""
    phi1, lam1 = to_radians(lat1, lon1)
    phi2, lam2 = to_radians(lat2, lon2)
    dlam = lam2 - lam1
    y = math.sin(dlam) * math.cos(phi2)
    x = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(dlam)
    return (math.degrees(math.atan2(y, x)) + 360) % 360


def destination(
    lat: float, lon: float, distance_m: float, bearing_deg: float
) -> tuple[float, float]:
    delta = distance_m / EARTH_RADIUS_M
    theta = math.radians(bearing_deg)
    phi1 = math.radians(lat)
    lam1 = math.radians(lon)
    sin_phi2 = math.sin(phi1) * math.cos(delta) + math.cos(phi1) * math.sin(delta) * math.cos(theta)
    phi2 = math.asin(max(-1.0, min(1.0, sin_phi2)))
    lam2 = lam1 + math.atan2(
        math.sin(theta) * math.sin(delta) * math.cos(phi1),
        math.cos(delta) - math.sin(phi1) * sin_phi2,
    )
    return math.degrees(phi2), ((math.degrees(lam2) + 540) % 360) - 180


def midpoint(lat1: float, lon1: float, lat2: float, lon2: float) -> tuple[float, float]:
    phi1, lam1 = to_radians(lat1, lon1)
    phi2, lam2 = to_radians(lat2, lon2)
    bx = math.cos(phi2) * math.cos(lam2 - lam1)
    by = math.cos(phi2) * math.sin(lam2 - lam1)
    phi3 = math.atan2(
        math.sin(phi1) + math.sin(phi2),
        math.sqrt((math.cos(phi1) + bx) ** 2 + by**2),
    )
    lam3 = lam1 + math.atan2(by, math.cos(phi1) + bx)
    return math.degrees(phi3), ((math.degrees(lam3) + 540) % 360) - 180


def latlon_to_utm(
    lat: float, lon: float, force_zone: int | None = None
) -> tuple[float, float, int, str]:
    """Transverse Mercator (WGS84) -> (easting, northing, zone, letter)."""
    a = 6378137.0
    f = 1 / 298.257223563
    k0 = 0.9996
    e2 = f * (2 - f)
    ep2 = e2 / (1 - e2)

    zone = force_zone if force_zone else int((lon + 180) // 6) + 1
    zone = max(1, min(60, zone))
    if force_zone is None:
        # Standard UTM zone-map exceptions: south Norway and Svalbard.
        if 56 <= lat < 64 and 3 <= lon < 12:
            zone = 32
        elif 72 <= lat < 84:
            if 0 <= lon < 9:
                zone = 31
            elif 9 <= lon < 21:
                zone = 33
            elif 21 <= lon < 33:
                zone = 35
            elif 33 <= lon < 42:
                zone = 37
    lon_origin = math.radians(zone * 6 - 183)
    phi = math.radians(lat)
    lam = math.radians(lon)

    n = a / math.sqrt(1 - e2 * math.sin(phi) ** 2)
    t = math.tan(phi)
    c = ep2 * math.cos(phi) ** 2
    aa = math.cos(phi) * (lam - lon_origin)

    m = a * (
        (1 - e2 / 4 - 3 * e2**2 / 64 - 5 * e2**3 / 256) * phi
        - (3 * e2 / 8 + 3 * e2**2 / 32 + 45 * e2**3 / 1024) * math.sin(2 * phi)
        + (15 * e2**2 / 256 + 45 * e2**3 / 1024) * math.sin(4 * phi)
        - (35 * e2**3 / 3072) * math.sin(6 * phi)
    )

    easting = k0 * n * (
        aa
        + (1 - t**2 + c) * aa**3 / 6
        + (5 - 18 * t**2 + t**4 + 72 * c - 58 * ep2) * aa**5 / 120
    ) + 500000.0
    northing = k0 * (
        m
        + n * t * (
            aa**2 / 2
            + (5 - t**2 + 9 * c + 4 * c**2) * aa**4 / 24
            + (61 - 58 * t**2 + t**4 + 600 * c - 330 * ep2) * aa**6 / 720
        )
    )
    if lat < 0:
        northing += 10000000.0

    letters = "CDEFGHJKLMNPQRSTUVWX"
    band = letters[int((lat + 80) // 8)] if -80 <= lat <= 84 else "?"
    return easting, northing, zone, band


def _parse(context: ExecutionContext, name: str) -> float | None:
    raw = (context.options.get(name) or "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _check_lat_lon(lat: float | None, lon: float | None, prefix: str) -> str | None:
    if lat is None or lon is None:
        return f"{prefix}: both latitude and longitude are required."
    if not -90 <= lat <= 90:
        return f"{prefix}: latitude {lat} is out of range [-90, 90]."
    if not -180 <= lon <= 180:
        return f"{prefix}: longitude {lon} is out of range [-180, 180]."
    return None


class GeoCalcTool(Tool):
    metadata = ToolMetadata(
        name="geo_calc",
        description=(
            "Offline distance, bearing and UTM"
        ),
        category="geoint.recon.geo",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=[
            "sharkit run geo_calc --lat 40.4168 --lon -3.7038 --lat2 41.3874 --lon2 2.1686",
            "sharkit run geo_calc --action bearing --lat 40.4 --lon -3.7 --lat2 41.4 --lon2 2.16",
        ],
        tags=["distance", "bearing", "coordinates", "geodesic"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "action": OptionDefinition(
                name="action",
                description="Computation to perform",
                required=False,
                default="haversine",
                choices=list(ACTIONS),
            ),
            "lat": OptionDefinition(
                name="lat",
                description="Latitude of the first point (e.g. 40.4168)",
                required=False,
            ),
            "lon": OptionDefinition(
                name="lon",
                description="Longitude of the first point (e.g. -3.7038)",
                required=False,
            ),
            "lat2": OptionDefinition(
                name="lat2",
                description="Latitude of the second point (haversine/bearing/midpoint)",
                required=False,
            ),
            "lon2": OptionDefinition(
                name="lon2",
                description="Longitude of the second point (haversine/bearing/midpoint)",
                required=False,
            ),
            "distance": OptionDefinition(
                name="distance",
                description="Distance in metres (destination/bbox)",
                required=False,
            ),
            "bearing": OptionDefinition(
                name="bearing",
                description="Bearing in degrees, 0=N clockwise (destination)",
                required=False,
            ),
            "zone": OptionDefinition(
                name="zone",
                description="Force a UTM zone 1-60 (utm action, optional)",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        action = (context.options.get("action") or "haversine").strip().lower()
        if action not in ACTIONS:
            return Result(
                success=False,
                error=f"Unknown action {action!r}. Choose from: {', '.join(ACTIONS)}",
            )

        lat = _parse(context, "lat")
        lon = _parse(context, "lon")
        raw_lat = (context.options.get("lat") or "").strip()
        raw_lon = (context.options.get("lon") or "").strip()
        if (raw_lat and lat is None) or (raw_lon and lon is None):
            return Result(success=False, error="lat/lon must be decimal numbers.")
        if action != "utm":
            error = _check_lat_lon(lat, lon, "Point 1")
            if error:
                return Result(success=False, error=error)

        if action in ("haversine", "bearing", "midpoint"):
            lat2 = _parse(context, "lat2")
            lon2 = _parse(context, "lon2")
            raw2_lat = (context.options.get("lat2") or "").strip()
            raw2_lon = (context.options.get("lon2") or "").strip()
            if (raw2_lat and lat2 is None) or (raw2_lon and lon2 is None):
                return Result(success=False, error="lat2/lon2 must be decimal numbers.")
            error = _check_lat_lon(lat2, lon2, "Point 2")
            if error:
                return Result(success=False, error=error)

        lines: list[str] = []
        data: dict[str, object] = {"action": action}

        # The asserts below only narrow the already-validated coordinates for
        # mypy: a missing point returns an error above, so they never fire.
        if action == "haversine":
            assert lat is not None and lon is not None
            assert lat2 is not None and lon2 is not None
            distance = haversine(lat, lon, lat2, lon2)
            lines.append(f"Great-circle distance: {distance:,.1f} m ({distance / 1000:,.3f} km)")
            lines.append(f"  From: {lat}, {lon}")
            lines.append(f"  To:   {lat2}, {lon2}")
            data["metres"] = distance

        elif action == "bearing":
            assert lat is not None and lon is not None
            assert lat2 is not None and lon2 is not None
            degrees = initial_bearing(lat, lon, lat2, lon2)
            lines.append(f"Initial bearing: {degrees:.1f}° ({compass(degrees)})")
            lines.append(f"  From: {lat}, {lon}")
            lines.append(f"  To:   {lat2}, {lon2}")
            data["bearing"] = degrees

        elif action == "destination":
            assert lat is not None and lon is not None
            raw_distance = (context.options.get("distance") or "").strip()
            raw_bearing = (context.options.get("bearing") or "").strip()
            if not raw_distance or not raw_bearing:
                return Result(
                    success=False,
                    error=(
                        "The destination action needs --distance (metres) "
                        "and --bearing (degrees)."
                    ),
                )
            try:
                distance = float(raw_distance)
                degrees = float(raw_bearing)
            except ValueError:
                return Result(success=False, error="distance/bearing must be numbers.")
            if distance <= 0:
                return Result(success=False, error="distance must be greater than zero.")
            if not 0 <= degrees < 360:
                degrees = degrees % 360
            dest_lat, dest_lon = destination(lat, lon, distance, degrees)
            lines.append(f"Destination: {dest_lat:.6f}, {dest_lon:.6f}")
            lines.append(
                f"  {distance:,.1f} m from {lat}, {lon} at {degrees:.1f}° ({compass(degrees)})"
            )
            data.update({"lat": dest_lat, "lon": dest_lon})

        elif action == "midpoint":
            assert lat is not None and lon is not None
            assert lat2 is not None and lon2 is not None
            mid_lat, mid_lon = midpoint(lat, lon, lat2, lon2)
            lines.append(f"Midpoint: {mid_lat:.6f}, {mid_lon:.6f}")
            lines.append(f"  Between {lat}, {lon} and {lat2}, {lon2}")
            data.update({"lat": mid_lat, "lon": mid_lon})

        elif action == "bbox":
            assert lat is not None and lon is not None
            raw_distance = (context.options.get("distance") or "").strip()
            if not raw_distance:
                return Result(
                    success=False,
                    error="The bbox action needs --distance (radius in metres).",
                )
            try:
                radius = float(raw_distance)
            except ValueError:
                return Result(success=False, error="distance must be a number.")
            if radius <= 0:
                return Result(success=False, error="radius must be greater than zero.")
            north_lat, north_lon = destination(lat, lon, radius, 0)
            south_lat, south_lon = destination(lat, lon, radius, 180)
            east_lat, east_lon = destination(lat, lon, radius, 90)
            west_lat, west_lon = destination(lat, lon, radius, 270)
            min_lat = min(north_lat, south_lat, east_lat, west_lat)
            max_lat = max(north_lat, south_lat, east_lat, west_lat)
            min_lon = min(north_lon, south_lon, east_lon, west_lon)
            max_lon = max(north_lon, south_lon, east_lon, west_lon)
            lines.append(f"Bounding box for a {radius:,.0f} m radius around {lat}, {lon}:")
            lines.append(f"  South-west corner: {min_lat:.6f}, {min_lon:.6f}")
            lines.append(f"  North-east corner: {max_lat:.6f}, {max_lon:.6f}")
            data.update(
                {"min_lat": min_lat, "min_lon": min_lon, "max_lat": max_lat, "max_lon": max_lon}
            )

        elif action == "utm":
            if lat is None or lon is None:
                if not (raw_lat or raw_lon):
                    return Result(
                        success=False,
                        error="The utm action needs --lat and --lon (WGS84 decimal degrees).",
                    )
                return Result(success=False, error="lat/lon must be decimal numbers.")
            error = _check_lat_lon(lat, lon, "Point 1")
            if error:
                return Result(success=False, error=error)
            force_zone: int | None = None
            raw_zone = (context.options.get("zone") or "").strip()
            if raw_zone:
                try:
                    force_zone = int(raw_zone)
                except ValueError:
                    return Result(success=False, error="zone must be an integer 1-60.")
                if not 1 <= force_zone <= 60:
                    return Result(success=False, error="zone must be between 1 and 60.")
            easting, northing, zone, band = latlon_to_utm(lat, lon, force_zone)
            lines.append(f"UTM zone {zone}{band} (WGS84)")
            lines.append(f"  Easting:  {easting:,.2f} m")
            lines.append(f"  Northing: {northing:,.2f} m")
            lines.append(f"  Origin:   {lat}, {lon}")
            data.update(
                {
                    "easting": easting,
                    "northing": northing,
                    "zone": zone,
                    "band": band,
                }
            )

        lines.append("")
        lines.append(
            "Note: spherical model (mean Earth radius); sub-0.5% error vs the "
            "WGS84 ellipsoid — good for reconnaissance, not for surveying."
        )

        return Result(success=True, data={"result": "\n".join(lines), **data})
