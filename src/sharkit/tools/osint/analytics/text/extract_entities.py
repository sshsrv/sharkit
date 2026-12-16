from __future__ import annotations

import hashlib
import re
from pathlib import Path

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MAX_INPUT_CHARS = 5_000_000
TEXT_LIST_CAP = 50  # per type shown in the text box
DATA_LIST_CAP = 200  # per type kept in data

# Display order for the report.
TYPE_ORDER = (
    "emails",
    "urls",
    "phones",
    "usernames",
    "ipv4",
    "ipv6",
    "macs",
    "coordinates",
    "cves",
    "hashes",
    "uuids",
    "ibans",
    "dnis",
    "btc",
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Full IPv6 vocabulary, anchored so it cannot start/stop inside a hex run.
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:"
    r"[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}"
    r"|::"
    r")(?![0-9A-Fa-f:])",
    re.IGNORECASE,
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", re.IGNORECASE)
_PHONE_RE = re.compile(r"(?<![\w])\+\d(?:[ .-]?\d){7,14}(?![\w])")
_HEX_RE = re.compile(r"\b[a-fA-F0-9]{32,128}\b")
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_COORD_RE = re.compile(r"(?<![\w.])(-?\d{1,3}\.\d{3,})\s*,\s*(-?\d{1,3}\.\d{3,})(?![\w.])")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_IBAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Z0-9])", re.IGNORECASE)
_DNI_RE = re.compile(r"(?<![\w])(?:\d{8}[A-Z]|[XYZ]\d{7}[A-Z])(?![\w])", re.IGNORECASE)
# "@user" but not the @ inside an email local part. A doubled "@@user"
# yields the user behind the second @ instead of nothing or "@@user".
_USER_RE = re.compile(r"(?<![\w.+-])@([A-Za-z0-9_]{2,30}\b)")
_BTC_LEGACY_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_BTC_BECH32_RE = re.compile(r"\bbc1[ac-hj-np-z02-9]{11,71}\b", re.IGNORECASE)

_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _valid_dni(value: str) -> bool:
    """Spanish DNI/NIE control letter (X/Y/Z mapped to 0/1/2)."""
    if value[0].isdigit():
        number, letter = int(value[:8]), value[8]
    else:
        number = int({"X": "0", "Y": "1", "Z": "2"}[value[0]] + value[1:8])
        letter = value[8]
    return _DNI_LETTERS[number % 23] == letter


def _valid_iban(value: str) -> bool:
    """ISO 13616 mod-97 check."""
    rearranged = value[4:] + value[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(digits) % 97 == 1


def _valid_btc(value: str) -> bool:
    """Base58Check: version byte + payload + 4-byte double-SHA256 checksum."""
    number = 0
    for ch in value:
        index = _BASE58.find(ch)
        if index < 0:
            return False
        number = number * 58 + index
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    raw = b"\x00" * (len(value) - len(value.lstrip("1"))) + raw
    if len(raw) != 25:
        return False
    checksum = hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4]
    return checksum == raw[21:]


def _clean_url(match: str) -> str:
    return match.rstrip(".,;:!?)]}>'\"")


def extract_entities(text: str) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Pull OSINT-relevant identifiers out of a text blob (pure/offline)."""
    found: dict[str, list[str]] = {}

    def add(kind: str, value: str) -> None:
        bucket = found.setdefault(kind, [])
        if value not in bucket:
            bucket.append(value)

    for match in _EMAIL_RE.findall(text):
        add("emails", match.lower())

    for match in _URL_RE.findall(text):
        add("urls", _clean_url(match))

    for match in _PHONE_RE.findall(text):
        digits = re.sub(r"[ .-]", "", match)
        if 8 <= len(digits) <= 15:
            add("phones", digits)

    for match in _USER_RE.findall(text):
        add("usernames", f"@{match}")

    mac_spans: list[tuple[int, int]] = []
    for match in _MAC_RE.finditer(text):
        mac_spans.append(match.span())
        add("macs", match.group(0).lower())

    for match in _IPV6_RE.finditer(text):
        span = match.span()
        if any(span[0] < end and start < span[1] for start, end in mac_spans):
            continue  # a MAC address also fits the IPv6 grammar
        add("ipv6", match.group(0).lower())

    for match in _IPV4_RE.finditer(text):
        octets = match.group(0).split(".")
        if all(int(o) <= 255 for o in octets):
            add("ipv4", match.group(0))

    for lat_text, lon_text in _COORD_RE.findall(text):
        lat, lon = float(lat_text), float(lon_text)
        if abs(lat) <= 90 and abs(lon) <= 180:
            add("coordinates", f"{lat_text}, {lon_text}")

    for match in _CVE_RE.findall(text):
        add("cves", match.upper())

    for match in _HEX_RE.findall(text):
        kind = _HASH_LENGTHS.get(len(match))
        if kind:
            add("hashes", f"{kind}:{match.lower()}")

    for match in _UUID_RE.findall(text):
        add("uuids", match.lower())

    for match in _IBAN_RE.findall(text):
        value = match.upper()
        if _valid_iban(value):
            add("ibans", value)

    for match in _DNI_RE.findall(text):
        value = match.upper()
        if _valid_dni(value):
            add("dnis", value)

    for match in _BTC_LEGACY_RE.findall(text):
        if _valid_btc(match):
            add("btc", match)
    for match in _BTC_BECH32_RE.findall(text):
        add("btc", match.lower())

    counts = {kind: len(values) for kind, values in found.items()}
    return found, counts


class ExtractEntitiesTool(Tool):
    metadata = ToolMetadata(
        name="extract_entities",
        description=(
            "Extract IOCs and entities offline"
        ),
        category="osint.analytics.text",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#3498DB",
        examples=["sharkit run extract_entities --text \"Contact alice@example.com at 1.1.1.1\""],
        tags=["entities", "extract", "ioc", "parse"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "text": OptionDefinition(
                name="text",
                description="Text to analyse (mutually exclusive with --file)",
                required=False,
            ),
            "file": OptionDefinition(
                name="file",
                description="Local file to read and analyse (mutually exclusive with --text)",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        text = context.options.get("text") or ""
        file = (context.options.get("file") or "").strip()

        if text and file:
            return Result(
                success=False,
                error="Provide either --text or --file, not both.",
            )
        if not text and not file:
            return Result(
                success=False,
                error="Option 'text' or 'file' is required.",
            )

        if file:
            path = Path(file).expanduser()
            if not path.is_file():
                return Result(success=False, error=f"File not found: {path}")
            try:
                raw = path.read_bytes()[: MAX_INPUT_CHARS + 1]
            except OSError as exc:
                return Result(success=False, error=f"Cannot read {path}: {exc}")
            if len(raw) > MAX_INPUT_CHARS:
                return Result(
                    success=False,
                    error=f"File too large (limit {MAX_INPUT_CHARS} bytes).",
                )
            text = raw.decode("utf-8", errors="replace")

        if len(text) > MAX_INPUT_CHARS:
            return Result(
                success=False,
                error=f"Input too large (limit {MAX_INPUT_CHARS} characters).",
            )

        found, counts = extract_entities(text)
        total = sum(counts.values())

        lines: list[str] = []
        lines.append(f"Analysed {len(text)} characters, {total} entities found")
        if counts:
            summary = ", ".join(
                f"{kind}: {counts[kind]}"
                for kind in TYPE_ORDER
                if kind in counts
            )
            lines.append(f"  {summary}")
        else:
            lines.append("  No known entity patterns matched.")

        for kind in TYPE_ORDER:
            values = found.get(kind)
            if not values:
                continue
            lines.append("")
            shown = values[:TEXT_LIST_CAP]
            suffix = (
                f" ({len(values)} found)" if len(values) > len(shown) else f" ({len(values)})"
            )
            lines.append(f"{kind}{suffix}:")
            lines.extend(f"  {value}" for value in shown)
            if len(values) > len(shown):
                lines.append(f"  ... {len(values) - len(shown)} more")

        lines.append("")
        lines.append(
            "Note: DNI/IBAN/BTC entries are kept only when their checksum "
            "validates; a match is an identifier, not proof of ownership."
        )

        entities = {
            kind: values[:DATA_LIST_CAP] for kind, values in found.items()
        }
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "counts": counts,
                "entities": entities,
                "total": total,
            },
        )
