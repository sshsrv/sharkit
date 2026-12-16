from __future__ import annotations

import re

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

NON_ALNUM_RE = re.compile(r"[^0-9Xx]")

NOTE = "Offline checksum check only: no publisher or bookseller is queried."


def compact(value: str) -> str:
    """Uppercase and drop hyphens/spaces (``978-84-376-0494-7`` -> digits)."""
    return NON_ALNUM_RE.sub("", value).upper()


def isbn10_check_digit(body: str) -> str:
    """Check character for a 9-character ISBN-10 body (weights 10 down to 2)."""
    total = sum(
        weight * (10 if char == "X" else int(char))
        for weight, char in zip(range(10, 1, -1), body, strict=False)
    )
    remainder = (11 - total % 11) % 11
    return "X" if remainder == 10 else str(remainder)


def isbn10_valid(number: str) -> bool:
    if len(number) != 10:
        return False
    if not re.fullmatch(r"[0-9]{9}[0-9X]", number):
        return False
    total = sum(
        weight * (10 if char == "X" else int(char))
        for weight, char in zip(range(10, 0, -1), number, strict=False)
    )
    return total % 11 == 0


def ean13_check_digit(body: str) -> str:
    """Check digit for a 12-digit body (weights 1,3,1,3... from the left)."""
    total = sum(
        (1 if index % 2 == 0 else 3) * int(char) for index, char in enumerate(body)
    )
    return str((10 - total % 10) % 10)


def ean13_valid(number: str) -> bool:
    if len(number) != 13 or not number.isdigit():
        return False
    return ean13_check_digit(number[:12]) == number[12]


def isbn13_to_isbn10(number: str) -> str | None:
    """ISBN-10 equivalent of a 978-prefixed ISBN-13 (None for 979)."""
    if not number.startswith("978"):
        return None
    body = number[3:12]
    return body + isbn10_check_digit(body)


def isbn10_to_isbn13(number: str) -> str:
    body = "978" + number[:9]
    return body + ean13_check_digit(body)


class IsbnCheckTool(Tool):
    metadata = ToolMetadata(
        name="isbn_check",
        description="Validate ISBN/EAN barcodes and convert",
        category="osint.recon.documents",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#2980B9",
        examples=["sharkit run isbn_check --isbn 978-0-13-468599-1"],
        tags=["isbn", "book", "publication", "lookup"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "isbn": OptionDefinition(
                name="isbn",
                description="ISBN or EAN-13 to check (hyphens and spaces are ignored)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("isbn") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'isbn' is required.")

        number = compact(raw)
        computed: str | None = None

        if len(number) == 9:
            # ISBN-10 without its check character: calculator mode.
            number = number + isbn10_check_digit(number)
            computed = number
        elif len(number) == 12:
            # ISBN-13 / EAN-13 without its check digit: calculator mode.
            number = number + ean13_check_digit(number)
            computed = number
        elif len(number) not in (10, 13):
            return Result(
                success=False,
                error=(
                    f"{raw.strip()!r} has {len(number)} significant characters; an "
                    "ISBN-10 has 10 and an ISBN-13/EAN-13 has 13."
                ),
            )

        lines = [f"Input:       {raw.strip()}", f"Compact:     {number}"]
        valid = False

        if len(number) == 10:
            valid = isbn10_valid(number)
            lines.append("Format:      ISBN-10 (mod 11)")
            lines.append(f"Check char:  {number[9]}, expected {isbn10_check_digit(number[:9])}")
            isbn13 = isbn10_to_isbn13(number)
            lines.append(f"As ISBN-13:  {isbn13} ({'valid' if ean13_valid(isbn13) else 'invalid'})")
            if number[0] == "0" or number[0] == "1":
                lines.append("Group:       English-language (registration group 0/1)")
        else:
            is_isbn = number[:3] in ("978", "979")
            if is_isbn:
                lines.append("Format:      ISBN-13 (mod 10)")
                prefix = number[:3]
                suffix = "bookland" if prefix == "978" else "no ISBN-10 twin"
                lines.append(f"GS1 prefix:  {prefix} ({suffix})")
            else:
                lines.append("Format:      EAN-13 barcode (not a bookland 978/979 prefix)")
            lines.append(f"Check digit: {number[12]}, expected {ean13_check_digit(number[:12])}")
            valid = ean13_valid(number)
            if number.startswith("978"):
                isbn10 = isbn13_to_isbn10(number)
                if isbn10 is not None:
                    lines.append(
                        f"As ISBN-10:  {isbn10} "
                        f"({'valid' if isbn10_valid(isbn10) else 'invalid'})"
                    )

        if computed:
            valid = True
            lines.append(f"Computed:    {computed}")
            lines.append("Valid:       yes (check character computed from the number)")
        else:
            lines.append(f"Valid:       {'yes' if valid else 'no'}")
        lines.append(NOTE)

        data: dict[str, object] = {
            "result": "\n".join(lines),
            "valid": valid,
            "isbn": number,
            "format": "isbn10" if len(number) == 10 else "isbn13",
        }
        if computed:
            data["computed"] = computed
        return Result(success=True, data=data)
