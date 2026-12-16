from __future__ import annotations

import re

from sharkit.tools._esdata import BANK_BICS, BANK_ENTITIES
from sharkit.tools._eudata import IBAN_COUNTRIES, bban_length, bban_pattern
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

_NON_ALNUM_RE = re.compile(r"[^0-9A-Za-z]")


def compact(value: str) -> str:
    """Uppercase and drop separators (``ES91 2100...`` -> ``ES912100...``)."""
    return _NON_ALNUM_RE.sub("", value).upper()


def mod97(value: str) -> int:
    """ISO 7064 MOD 97-10 over the decimal expansion of the string.

    Letters expand to their two digit values (A=10, ... Z=35), so each of
    those digits goes through the modulo separately.
    """
    remainder = 0
    for char in value:
        expansion = str(ord(char) - 55) if char.isalpha() else char
        for digit in expansion:
            remainder = (remainder * 10 + int(digit)) % 97
    return remainder


def expected_check_digits(iban: str) -> str:
    """The two digits that make ``iban`` (placeholders in position 2-3) valid."""
    body = iban[4:] + iban[:2] + "00"
    return f"{98 - mod97(body):02d}"


def ccc_check_digits(ccc: str) -> str:
    """The two internal control digits of a Spanish CCC (art. 27 BEG)."""

    def part(number: str) -> str:
        total = sum(int(digit) * 2**index for index, digit in enumerate(number))
        total %= 11
        return str(total if total < 2 else 11 - total)

    return part("00" + ccc[:8]) + part(ccc[10:])


def group(value: str) -> str:
    """IBAN presentation format: four character groups."""
    return " ".join(value[index : index + 4] for index in range(0, len(value), 4))


class IbanCheckTool(Tool):
    metadata = ToolMetadata(
        name="iban_check",
        description=(
            "Validate and decode an IBAN"
        ),
        category="osint.recon.financial",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#9B59B6",
        examples=["sharkit run iban_check --iban ES9121000418450200051332"],
        tags=["iban", "bank", "financial", "validation"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "iban": OptionDefinition(
                name="iban",
                description="IBAN to check (a 20 digit Spanish CCC is converted to its IBAN)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("iban") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'iban' is required.")

        text = compact(raw)
        note = "Offline check of the number structure: no bank is contacted."
        converted = False

        if text.isdigit() and len(text) == 20:
            check = expected_check_digits("ES00" + text)
            text = f"ES{check}{text}"
            converted = True

        lines = [f"Input:   {raw.strip()}"]
        if converted:
            lines.append(f"CCC:     Spanish account number, converted to IBAN {group(text)}")
        lines.append(f"IBAN:    {group(text)}")

        if len(text) < 4:
            return Result(success=False, error=f"{raw!r} is too short to be an IBAN.")

        country_code = text[:2]
        country = IBAN_COUNTRIES.get(country_code)
        if country is None:
            lines.append(f"Country: {country_code} (unknown/unsupported country code)")
            lines.append("Valid:   no")
            lines.append(note)
            return Result(success=True, data={"result": "\n".join(lines), "valid": False})

        name, spec = country
        expected_length = 4 + bban_length(spec)
        lines.append(f"Country: {name} ({country_code})")
        lines.append(f"Length:  {len(text)} / {expected_length} expected")

        given_digits = text[2:4]
        expected_digits = expected_check_digits(text)
        checksum_ok = given_digits == expected_digits and text.isalnum()
        lines.append(
            f"MOD-97:  {'valid' if checksum_ok else 'invalid'} "
            f"(given {given_digits}, expected {expected_digits})"
        )

        bban = text[4:]
        structurally_ok = bool(bban_pattern(spec).fullmatch(bban))
        lines.append(
            f"BBAN:    {bban} ({'structure ok' if structurally_ok else 'structure mismatch'})"
        )

        valid = checksum_ok and len(text) == expected_length and structurally_ok

        bic = ""
        if country_code == "ES":
            entity, office, control, account = bban[:4], bban[4:8], bban[8:10], bban[10:]
            bank = BANK_ENTITIES.get(entity)
            bic = BANK_BICS.get(entity, "")
            internal = ccc_check_digits(bban)
            lines.append(f"Entity:  {entity} = {bank or 'not in the bundled list'}")
            if bic:
                lines.append(f"BIC:     {bic}")
            lines.append(f"Office:  {office}")
            lines.append(f"Account: {account}")
            lines.append(
                f"CCC DC:  {control} "
                f"({'valid' if control == internal else f'invalid, expected {internal}'})"
            )
            if control != internal:
                valid = False

        lines.append(f"Valid:   {'yes' if valid else 'no'}")
        lines.append(note)
        return Result(
            success=True,
            data={"result": "\n".join(lines), "valid": valid, "bic": bic},
        )
