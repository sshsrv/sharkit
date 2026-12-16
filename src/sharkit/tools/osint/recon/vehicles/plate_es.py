from __future__ import annotations

import re

from sharkit.tools._esdata import (
    PLATE_CONSONANTS,
    PLATE_DIPLOMATIC_PREFIXES,
    PLATE_PROVINCES_1971,
    PLATE_PROVINCES_LEGACY,
    PLATE_SPECIAL_PREFIXES,
)
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

_SEPARATORS_RE = re.compile(r"[^0-9A-Za-z]")
_NATIONAL_RE = re.compile(r"^(\d{4})([A-Z]{3})$")
_SPECIAL_RE = re.compile(r"^([CTPSVEHR])(\d{4})([A-Z]{3})$")
_DIPLOMATIC_RE = re.compile(r"^(CD|CC|TA|OI)(\d{3})(\d{3})$")
_PROVINCIAL_RE = re.compile(r"^([A-Z]{1,2})(\d{4})([A-Z]{1,2})$")
_LEGACY_RE = re.compile(r"^([A-Z]{1,3})(\d{1,6})$")

_CONSONANTS = set(PLATE_CONSONANTS)
_LETTER_ORDER = {letter: index for index, letter in enumerate(PLATE_CONSONANTS)}
_SERIES_SIZE = len(PLATE_CONSONANTS) ** 3  # 20^3 = 8000 letter blocks (80M plates)


def compact(value: str) -> str:
    """Uppercase and drop separators (``1234-ABC`` -> ``1234ABC``)."""
    return _SEPARATORS_RE.sub("", value).upper()


def series_position(letters: str) -> int:
    """0-based position of a three letter block in the BBB..ZZZ sequence."""
    position = 0
    for letter in letters:
        position = position * len(PLATE_CONSONANTS) + _LETTER_ORDER[letter]
    return position


class PlateEsTool(Tool):
    metadata = ToolMetadata(
        name="plate_es",
        description=(
            "Decode a Spanish registration plate"
        ),
        category="osint.recon.vehicles",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#2ECC71",
        examples=["sharkit run plate_es --plate 1234BCD"],
        tags=["vehicle", "license-plate", "spain", "matricula"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "plate": OptionDefinition(
                name="plate",
                description="Plate to decode (separators are ignored)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("plate") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'plate' is required.")

        text = compact(raw)
        lines = [f"Plate:   {raw.strip()}"]
        valid = True
        system = "unknown"

        match = _DIPLOMATIC_RE.match(text)
        if match:
            system = "diplomatic"
            prefix, country, vehicle = match.groups()
            lines.append("System:  diplomatic")
            lines.append(f"Service: {PLATE_DIPLOMATIC_PREFIXES[prefix]}")
            lines.append(f"Country: code {country} (issuing state)")
            lines.append(f"Vehicle: sequence {vehicle}")
            lines.append("Format:  2 letters + 3 country digits + 3 vehicle digits")
            return self._done(lines, valid, system)

        match = _SPECIAL_RE.match(text)
        if match:
            system = "special"
            prefix, number, letters = match.groups()
            description = PLATE_SPECIAL_PREFIXES[prefix]
            lines.append("System:  special series")
            lines.append(f"Series:  {prefix} = {description}")
            lines.append(f"Number:  {number}")
            lines.append(f"Letters: {letters}")
            lines.append("Format:  1 letter + 4 digits + 3 consonants")
            valid = all(letter in _CONSONANTS for letter in letters)
            if not valid:
                lines.append(
                    f"Letters: invalid (allowed: {PLATE_CONSONANTS} - no vowels, no N/Q)"
                )
            return self._done(lines, valid, system)

        match = _NATIONAL_RE.match(text)
        if match:
            system = "national"
            number, letters = match.groups()
            lines.append("System:  national (in force since 18/09/2000)")
            lines.append(f"Number:  {number}")
            lines.append(f"Letters: {letters}")
            bad = [letter for letter in letters if letter not in _CONSONANTS]
            if bad:
                valid = False
                lines.append(
                    f"Letters: invalid {','.join(bad)} "
                    f"(allowed: {PLATE_CONSONANTS} - no vowels, no N/Q)"
                )
                return self._done(lines, valid, system)
            position = series_position(letters)
            ordinal = position * 10000 + int(number)
            lines.append(
                "Format:  4 digits + 3 consonants (BBB is the first block, ZZZ the last)"
            )
            lines.append(
                f"Series:  block {letters} = {position + 1} of {_SERIES_SIZE}"
            )
            lines.append(
                f"Roughly: #{ordinal} plate issued under the system "
                f"(each block covers 10000 numbers)"
            )
            lines.append("Note:    national plates carry no province since 2000")
            return self._done(lines, valid, system)

        match = _PROVINCIAL_RE.match(text)
        if match:
            system = "provincial-alphanumeric"
            sigla, number, suffix = match.groups()
            province = PLATE_PROVINCES_1971.get(sigla)
            lines.append("System:  provincial alphanumeric (1971-2000)")
            lines.append(f"Sigla:   {sigla}" + (f" = {province}" if province else ""))
            lines.append(f"Number:  {number}")
            lines.append(f"Series:  {suffix}")
            if province is None:
                valid = False
                lines.append("Sigla:   unknown province code for this system")
            lines.append("Format:  province + 4 digits + 1-2 series letters")
            return self._done(lines, valid, system)

        match = _LEGACY_RE.match(text)
        if match:
            system = "provincial-numeric"
            sigla, number = match.groups()
            province = (
                PLATE_PROVINCES_1971.get(sigla)
                or PLATE_PROVINCES_LEGACY.get(sigla)
            )
            lines.append("System:  provincial numeric (1900-1971)")
            lines.append(f"Sigla:   {sigla}" + (f" = {province}" if province else ""))
            lines.append(f"Number:  {number}")
            lines.append("Format:  province sigla + up to 6 digits")
            if province is None:
                valid = False
                lines.append("Sigla:   unknown province code for this system")
            return self._done(lines, valid, system)

        valid = False
        lines.append("System:  none matched")
        lines.append(
            "Tried:   1234 ABC (national), A1234 ABC (special), "
            "CD123456 (diplomatic), B-1234-AB (provincial), M-123456 (legacy)"
        )
        lines.append(f"Compact: {text or '(empty)'}")
        return self._done(lines, valid, system)

    @staticmethod
    def _done(lines: list[str], valid: bool, system: str) -> Result:
        lines.append(f"Valid:   {'yes' if valid else 'no'}")
        lines.append("Offline decode of the plate structure: no registry is queried.")
        return Result(
            success=True,
            data={"result": "\n".join(lines), "valid": valid, "system": system},
        )
