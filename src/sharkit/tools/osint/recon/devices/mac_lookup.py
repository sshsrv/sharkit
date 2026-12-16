from __future__ import annotations

import csv
import io
import re

from sharkit.network.feeds import fetch_feed
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    parse_bool,
)

# IEEE's public OUI registry (MA-L/MA-M/MA-S assignments), plain CSV.
OUI_CSV_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_CACHE_NAME = "ieee_oui.csv"
OUI_TTL_HOURS = 24.0 * 30  # assignments change slowly

MAC_RE = re.compile(r"[0-9A-Fa-f]{12}")
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")


def normalize_mac(raw: str) -> str | None:
    """Reduce any MAC presentation to12 lowercase hex chars."""
    digits = re.sub(r"[^0-9A-Fa-f]", "", raw)
    if len(digits) != 12:
        return None
    return digits.lower()


def _parse_oui(content: bytes) -> dict[str, str]:
    """assignment (6/9/12 hex, lowercase) -> 'Registry, Organization'."""
    table: dict[str, str] = {}
    try:
        text = content.decode("utf-8-sig", "replace")
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            assignment = (row.get("Assignment") or "").strip().lower()
            registry = (row.get("Registry") or "").strip()
            org = (row.get("Organization Name") or "").strip()
            if not assignment or not org:
                continue
            if not HEX_RE.match(assignment):
                continue
            table[assignment] = f"{registry or 'OUI'}: {org}"
    except Exception:
        return {}
    return table


def lookup(mac_hex: str, table: dict[str, str]) -> str | None:
    """Longest-prefix match: MA-S (12), MA-M (9), MA-L (6)."""
    for length in (12, 9, 6):
        entry = table.get(mac_hex[:length])
        if entry:
            return entry
    return None


class MacLookupTool(Tool):
    metadata = ToolMetadata(
        name="mac_lookup",
        description="Find a MAC vendor (IEEE OUI)",
        category="osint.recon.devices",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#34495E",
        examples=["sharkit run mac_lookup --mac 00:11:22:33:44:55"],
        tags=["mac", "vendor", "oui", "network"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "mac": OptionDefinition(
                name="mac",
                description=(
                    "MAC address (any format: AA:BB:CC:DD:EE:FF, "
                    "AA-BB-..., AABB.CCDD.EEFF)"
                ),
                required=True,
            ),
            "refresh": OptionDefinition(
                name="refresh",
                description="Re-download the IEEE OUI registry instead of using the cached copy",
                required=False,
                default="false",
                type="bool",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("mac") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'mac' is required.")
        mac_hex = normalize_mac(raw)
        if mac_hex is None:
            return Result(
                success=False,
                error=f"{raw!r} is not a MAC address (expected 12 hex digits).",
            )

        refresh = parse_bool(context.options.get("refresh"))
        try:
            content = fetch_feed(
                OUI_CSV_URL,
                OUI_CACHE_NAME,
                ttl_hours=0.0 if refresh else OUI_TTL_HOURS,
            )
        except Exception as exc:
            return Result(success=False, error=f"Cannot load the IEEE OUI registry: {exc}")

        table = _parse_oui(content)
        if not table:
            return Result(
                success=False,
                error="The cached IEEE OUI registry looks corrupt; re-run with --refresh.",
            )

        entry = lookup(mac_hex, table)
        lines = [f"MAC address: {raw}", f"Normalized: {mac_hex}"]

        # Locally administered addresses flip the second-least-significant
        # bit of the first octet and never appear in the OUI registry.
        first_octet = int(mac_hex[:2], 16)
        local = bool(first_octet & 0x02)

        if entry:
            registry, _, org = entry.partition(": ")
            lines.append(f"Registry:   {registry}")
            lines.append(f"Vendor:     {org}")
            matched = next(
                size for size in (12, 9, 6) if mac_hex[:size] in table
            )
            if matched < 12:
                lines.append(
                    f"Matched on a {matched}-digit assignment "
                    f"({'private' if matched == 9 else 'company'} OUI)."
                )
        else:
            lines.append("Vendor:     not found in the IEEE OUI registry")
        if local:
            lines.append(
                "Note:       locally administered address (bit set in the "
                "first octet) — generated by software, so it has no vendor."
            )
        lines.append(
            "Source: IEEE Registration Authority public OUI file "
            "(cached locally; --refresh re-downloads)."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "mac": mac_hex,
                "vendor": entry.partition(": ")[2] if entry else "",
                "found": entry is not None,
                "locally_administered": local,
            },
        )
