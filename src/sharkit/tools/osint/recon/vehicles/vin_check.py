from __future__ import annotations

import json
import re

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    parse_bool,
)

VIN_LENGTH = 17
NHTSA_API = "https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{vin}?format=json"

# vPIC fields worth showing, in display order (empty ones are skipped).
DECODE_FIELDS = (
    ("Make", "Make"),
    ("Model", "Model"),
    ("Model year", "ModelYear"),
    ("Manufacturer", "Manufacturer"),
    ("Vehicle type", "VehicleType"),
    ("Body class", "BodyClass"),
    ("Engine", "EngineCylinders"),
    ("Displacement", "DisplacementL"),
    ("Fuel", "FuelTypePrimary"),
    ("Drive", "DriveType"),
    ("Plant", "PlantCity"),
    ("Country", "PlantCountry"),
)
# I, O and Q are never used: they look like 1, 0 and 0.
FORBIDDEN = "IOQ"
NON_ALNUM_RE = re.compile(r"[^0-9A-Za-z]")

# Positional weights of the check-digit sum (49 CFR 565). Position 9 carries
# weight 0 because that is where the check digit itself sits.
WEIGHTS = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)

# Letter -> value used by the sum (I, O and Q do not appear).
TRANSLITERATION = {
    **{str(digit): digit for digit in range(10)},
    **{letter: value for letter, value in zip("ABCDEFGH", range(1, 9), strict=False)},
    **{letter: value for letter, value in zip("JKLMN", range(1, 6), strict=False)},
    "P": 7,
    "R": 9,
    **{letter: value for letter, value in zip("STUVWXYZ", range(2, 10), strict=False)},
}

# 30 model-year codes cycling every 30 years: 1980-2009 and 2010-2039.
YEAR_CODES = "ABCDEFGHJKLMNPRSTVWXY123456789"

# Small offline subset of WMIs, verified against the NHTSA vPIC database.
WMI_MANUFACTURERS = {
    "1C3": "Chrysler",
    "1FA": "Ford",
    "1FT": "Ford",
    "1G1": "Chevrolet",
    "1HD": "Harley-Davidson",
    "1M8": "Motor Coach Industries",
    "2C4": "Chrysler Canada",
    "3VW": "Volkswagen",
    "4T1": "Toyota",
    "5YJ": "Tesla",
    "JHM": "Honda",
    "JM1": "Mazda",
    "JTD": "Toyota",
    "KMH": "Hyundai",
    "KND": "Kia",
    "NM0": "Ford (Turkey)",
    "SAL": "Land Rover",
    "SAJ": "Jaguar",
    "U5Y": "Hyundai",
    "VF1": "Renault",
    "W0L": "Opel",
    "WBA": "BMW",
    "WDB": "Mercedes-Benz",
    "WDD": "Mercedes-Benz",
    "ZFA": "Fiat",
}

NOTE = "Offline structural check only: no manufacturer database is queried."
DECODE_NOTE = (
    "Decoded via NHTSA vPIC (US DOT): the database covers North American "
    "VINs best; other regions may decode partially."
)


def _nhtsa_decode(vin: str) -> tuple[list[str], str | None]:
    """Decode a VIN through NHTSA's public vPIC API.

    Returns (display lines, error). The error is non-fatal: the structural
    result above still stands on its own.
    """
    url = NHTSA_API.format(vin=vin)
    with HttpClient() as client:
        try:
            resp = client.get(url, timeout=30, strict=False)
        except Exception as exc:
            return [], f"NHTSA vPIC request failed: {exc}"
    if resp.status_code != 200:
        return [], f"NHTSA vPIC returned HTTP {resp.status_code}."
    try:
        payload = json.loads(resp.content)
    except Exception:
        return [], "NHTSA vPIC returned a non-JSON response."
    results = payload.get("Results") or []
    if not results or not isinstance(results[0], dict):
        return [], "NHTSA vPIC returned no results."

    row = results[0]
    lines: list[str] = []
    for label, key in DECODE_FIELDS:
        value = str(row.get(key) or "").strip()
        if value and value not in ("Not Applicable", "NULL"):
            lines.append(f"  {label:<14}: {value}")
    error_text = str(row.get("ErrorText") or "").strip()
    if error_text:
        lines.append(f"  vPIC note    : {error_text}")
    if not lines:
        return [], "NHTSA vPIC has no data for this VIN."
    return lines, None


def compact(value: str) -> str:
    """Uppercase and drop separators (``wba-aph 5c55ba123456`` -> 17 chars)."""
    return NON_ALNUM_RE.sub("", value).upper()


def transliterate(char: str) -> int | None:
    return TRANSLITERATION.get(char)


def compute_check_digit(body: str) -> str | None:
    """Check digit for a 17-character VIN with any character at position 9."""
    if len(body) != VIN_LENGTH:
        return None
    total = 0
    for char, weight in zip(body, WEIGHTS, strict=False):
        if char in FORBIDDEN:
            return None
        value = transliterate(char)
        if value is None:
            return None
        total += value * weight
    remainder = total % 11
    return "X" if remainder == 10 else str(remainder)


def model_years(code: str) -> tuple[int, ...]:
    """Both candidates of the 30-year cycle for a 10th-position code."""
    index = YEAR_CODES.find(code)
    if index < 0:
        return ()
    return (1980 + index, 2010 + index)


class VinCheckTool(Tool):
    metadata = ToolMetadata(
        name="vin_check",
        description="Validate a VIN and decode year",
        category="osint.recon.vehicles",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=["sharkit run vin_check --vin 1HGCM82633A004352"],
        tags=["vin", "vehicle", "chassis", "decode"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "vin": OptionDefinition(
                name="vin",
                description="Vehicle Identification Number (separators are ignored)",
                required=True,
            ),
            "decode": OptionDefinition(
                name="decode",
                description=(
                    "Also decode make/model/year via NHTSA vPIC"
                ),
                required=False,
                default="false",
                type="bool",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("vin") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'vin' is required.")

        vin = compact(raw)
        computed: str | None = None

        if len(vin) == VIN_LENGTH - 1:
            # Check digit missing: calculator mode, same idea as dni_check.
            body = vin[:8] + "0" + vin[8:]
            expected = compute_check_digit(body)
            if expected is None:
                return Result(
                    success=False,
                    error="The VIN contains characters outside the allowed alphabet.",
                )
            vin = body[:8] + expected + body[9:]
            computed = vin
        elif len(vin) != VIN_LENGTH:
            return Result(
                success=False,
                error=(
                    f"{raw.strip()!r} is {len(vin)} characters long; a VIN has "
                    f"exactly {VIN_LENGTH} (I, O and Q are not allowed)."
                ),
            )

        forbidden = sorted({char for char in vin if char in FORBIDDEN})
        bad = sorted({char for char in vin if transliterate(char) is None})

        lines = [f"VIN:         {vin}", f"Length:      {len(vin)} / {VIN_LENGTH} expected"]
        if forbidden:
            lines.append(f"Charset:     invalid, contains {', '.join(forbidden)}")
        elif bad:
            lines.append(f"Charset:     invalid, unexpected {', '.join(bad)}")
        else:
            lines.append("Charset:     ok (I, O and Q are not allowed)")

        wmi, vds, vis = vin[:3], vin[3:9], vin[9:]
        manufacturer = WMI_MANUFACTURERS.get(wmi)
        lines.append(
            f"WMI:         {wmi}"
            + (f" = {manufacturer}" if manufacturer else " (not in the bundled list)")
        )
        lines.append(f"VDS:         {vds}")
        lines.append(f"VIS:         {vis}")

        year_code = vin[9]
        years = model_years(year_code)
        if years:
            lines.append(
                f"Model year:  {year_code} -> {' / '.join(str(y) for y in years)} "
                "(30-year cycle)"
            )
        else:
            lines.append(f"Model year:  {year_code!r} is not a valid year code")
        lines.append(f"Plant code:  {vin[10]}")
        lines.append(f"Serial:      {vin[11:]}")

        expected = compute_check_digit(vin)
        given = vin[8]
        if expected is None:
            lines.append(f"Check digit: position 9 = {given} (cannot be computed)")
            valid = False
        else:
            lines.append(
                f"Check digit: position 9 = {given}, expected {expected}"
            )
            valid = given == expected and not forbidden and not bad

        if computed:
            # The tool filled the missing position itself, so the result is
            # valid by construction.
            valid = True
            lines.append(f"Computed:    {computed}")
            lines.append("Valid:       yes (check digit computed from the VIN)")
        else:
            lines.append(f"Valid:       {'yes' if valid else 'no'}")

        if parse_bool(context.options.get("decode")):
            decoded, decode_error = _nhtsa_decode(vin)
            lines.append("")
            lines.append("NHTSA vPIC decode:")
            if decoded:
                lines.extend(decoded)
                lines.append(DECODE_NOTE)
            else:
                lines.append(f"  unavailable ({decode_error})")
                lines.append(NOTE)
        else:
            lines.append(NOTE)

        data: dict[str, object] = {
            "result": "\n".join(lines),
            "valid": valid,
            "wmi": wmi,
            "manufacturer": manufacturer or "",
        }
        if computed:
            data["computed"] = computed
        return Result(success=True, data=data)
