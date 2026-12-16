from __future__ import annotations

import re

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

IMEI_LENGTH = 15
NON_DIGIT_RE = re.compile(r"[^0-9]")

NOTE = "Offline Luhn check only: the GSMA TAC database is not queried."


def compact(value: str) -> str:
    """Keep digits only (``35-6938 03564380 9`` -> ``356938035643809``)."""
    return NON_DIGIT_RE.sub("", value)


def luhn_check_digit(body: str) -> str:
    """Check digit that makes ``body`` a valid Luhn number (15 digits total).

    ``body`` holds positions 1..14, so its last digit is the one that gets
    doubled: walking the body from the right, the even indexes are doubled.
    """
    total = 0
    for index, char in enumerate(reversed(body)):
        digit = int(char)
        if index % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return str((10 - total % 10) % 10)


def luhn_valid(number: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(number)):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


class ImeiCheckTool(Tool):
    metadata = ToolMetadata(
        name="imei_check",
        description="Validate an IMEI and decode its TAC",
        category="osint.recon.devices",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#8E44AD",
        examples=["sharkit run imei_check --imei 490154203237518"],
        tags=["imei", "device", "phone", "tac"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "imei": OptionDefinition(
                name="imei",
                description="IMEI to check (separators are ignored)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("imei") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'imei' is required.")

        number = compact(raw)
        computed: str | None = None

        if len(number) == IMEI_LENGTH - 1:
            # Check digit missing: calculator mode, like dni_check.
            expected = luhn_check_digit(number)
            number = number + expected
            computed = number
        elif len(number) != IMEI_LENGTH:
            return Result(
                success=False,
                error=(
                    f"{raw.strip()!r} has {len(number)} digits; an IMEI has exactly "
                    f"{IMEI_LENGTH} (14 digits + check digit)."
                ),
            )

        tac, snr, check = number[:8], number[8:14], number[14]
        expected = luhn_check_digit(number[:14])
        valid = check == expected

        lines = [
            f"IMEI:        {number}",
            f"Length:      {len(number)} / {IMEI_LENGTH} expected",
            f"TAC:         {tac} (type allocation code - identifies the model)",
            f"SNR:         {snr} (serial number, unique per device)",
            f"Check digit: {check}, expected {expected} (Luhn)",
        ]
        if computed:
            valid = True
            lines.append(f"Computed:    {computed}")
            lines.append("Valid:       yes (check digit computed from the number)")
        else:
            lines.append(f"Valid:       {'yes' if valid else 'no'}")
        lines.append(NOTE)

        data: dict[str, object] = {
            "result": "\n".join(lines),
            "valid": valid,
            "tac": tac,
            "snr": snr,
        }
        if computed:
            data["computed"] = computed
        return Result(success=True, data=data)
