from __future__ import annotations

import re

from sharkit.tools._esdata import POSTAL_CAPITAL_PREFIX, POSTAL_PROVINCES
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

_NON_DIGITS_RE = re.compile(r"[^0-9]")


class PostalEsTool(Tool):
    metadata = ToolMetadata(
        name="postal_es",
        description="Decode Spanish postal codes",
        category="osint.recon.addresses",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E67E22",
        examples=["sharkit run postal_es --postal-code 28001"],
        tags=["postal", "spain", "address", "zipcode"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "postal_code": OptionDefinition(
                name="postal_code",
                description="5 digit postal code, or just the 2 province digits",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("postal_code") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'postal_code' is required.")

        text = _NON_DIGITS_RE.sub("", raw)
        if not text:
            return Result(success=False, error=f"{raw!r} contains no digits.")

        lines = [f"Input:    {raw.strip()}"]
        valid = True

        if len(text) == 5:
            code = text
            province_code = code[:2]
            province = POSTAL_PROVINCES.get(province_code)
            lines.append(f"Code:     {code}")
            lines.append(f"Prefix:   {province_code} (province identifier)")
            if province is None:
                valid = False
                lines.append("Province: unknown prefix (valid codes run 01-52)")
            else:
                name, region = province
                lines.append(f"Province: {name}")
                lines.append(f"Region:   {region}")
                lines.append(f"Range:    {province_code}000-{province_code}999")
            capital = POSTAL_CAPITAL_PREFIX.get(code[:3])
            if capital:
                lines.append(f"Zone:     {code[:3]} = {capital} (capital area)")
            elif province is not None:
                lines.append(
                    f"Zone:     {code[:3]} = rest of the province "
                    "(0xx is the capital area)"
                )
            lines.append(
                "Structure: 2 digits province + 3 digits sector/distribution zone"
            )
        elif len(text) == 2:
            province = POSTAL_PROVINCES.get(text)
            lines.append(f"Prefix:   {text}")
            if province is None:
                valid = False
                lines.append("Province: unknown prefix (valid codes run 01-52)")
            else:
                name, region = province
                lines.append(f"Province: {name}")
                lines.append(f"Region:   {region}")
                lines.append(f"Range:    {text}000-{text}999")
                capital = POSTAL_CAPITAL_PREFIX.get(text + "0")
                if capital:
                    lines.append(f"Example:  {text}001 = {capital}")
            lines.append("Hint:     give 5 digits to locate a specific zone")
        else:
            valid = False
            lines.append(
                f"Digits:   {len(text)} (a Spanish postal code has 5, "
                "or 2 for a province prefix)"
            )

        lines.append(f"Valid:    {'yes' if valid else 'no'}")
        lines.append(
            "Offline decoding of the official postcode ranges: "
            "no address or holder lookup is performed."
        )
        return Result(
            success=True,
            data={"result": "\n".join(lines), "valid": valid},
        )
