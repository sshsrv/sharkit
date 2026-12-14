from __future__ import annotations

import re

from sharkit.tools._phonedata import (
    COUNTRY_NAMES,
    NSN_LENGTHS,
    REGION_CC,
    TRUNK_PREFIX,
    TYPE_PREFIXES,
)
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

SEPARATORS_RE = re.compile(r"[\s.\-()/]")
NON_GEO_CODES = {"870", "878", "881", "882", "979"}
MAX_DIGITS = 20


def normalize(number: str) -> str:
    """Strip formatting and turn the 00 international prefix into '+'."""
    cleaned = SEPARATORS_RE.sub("", number.strip())
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    return cleaned


def split_cc(digits: str) -> tuple[str, str] | None:
    """Split ``digits`` (no '+') into (calling code, NSN), longest match first."""
    best = ""
    for code in COUNTRY_NAMES:
        if digits.startswith(code) and len(code) > len(best):
            best = code
    if not best:
        return None
    return best, digits[len(best) :]


def match_type(cc: str, nsn: str) -> tuple[str, str] | None:
    """Longest NSN prefix wins; ties go mobile > fixed > ambiguous."""
    entry = TYPE_PREFIXES.get(cc)
    if not entry:
        return None
    mobile, fixed, either = entry

    best_prefix = ""
    best_label = ""
    best_rank = -1
    groups = (
        ("mobile", mobile),
        ("fixed line", fixed),
        ("fixed line or mobile", either),
    )
    for rank, (label, prefixes) in enumerate(groups):
        prefix = max((p for p in prefixes if nsn.startswith(p)), key=len, default="")
        if not prefix:
            continue
        if not best_prefix or (len(prefix), -rank) > (len(best_prefix), -best_rank):
            best_prefix, best_label, best_rank = prefix, label, rank
    if not best_prefix:
        return None
    return best_label, best_prefix


class PhoneIntlTool(Tool):
    metadata = ToolMetadata(
        name="phone_intl",
        description=(
            "Parse an international phone number offline: country, calling "
            "code, national number, possible lengths and mobile/fixed type "
            "from ITU numbering data"
        ),
        category="osint.recon.phones",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "number": OptionDefinition(
                name="number",
                description=(
                    "Phone number; international format (+CC / 00CC) is "
                    "preferred, national format needs --country"
                ),
                required=True,
            ),
            "country": OptionDefinition(
                name="country",
                description=(
                    "ISO 3166-1 alpha-2 region (e.g. ES) used to interpret a "
                    "number written in national format"
                ),
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("number") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'number' is required.")

        country = (context.options.get("country") or "").strip().upper()
        if country and country not in REGION_CC:
            return Result(
                success=False,
                error=(
                    f"Unknown country {country!r}: use an ISO 3166-1 alpha-2 "
                    "region code such as ES, GB or US."
                ),
            )

        normalized = normalize(raw)
        if not normalized:
            return Result(success=False, error="The number contains no digits.")
        if not normalized.startswith("+") and not normalized.isdigit():
            return Result(
                success=False,
                error=(
                    "Unexpected characters in the number: use digits, spaces "
                    "and + only."
                ),
            )
        if len(normalized.strip("+")) > MAX_DIGITS:
            return Result(
                success=False,
                error=f"Number too long (max {MAX_DIGITS} digits).",
            )

        if normalized.startswith("+"):
            split = split_cc(normalized[1:])
            if split is None:
                return Result(
                    success=False,
                    error=(
                        f"Unknown calling code in {raw.strip()!r}: no "
                        "country calling code matches those digits."
                    ),
                )
            cc, nsn = split
            if not nsn:
                return Result(
                    success=False,
                    error=(
                        f"{raw.strip()!r} is only a calling code (+{cc}), "
                        "not a full number."
                    ),
                )
            if not nsn.isdigit():
                return Result(
                    success=False,
                    error="Unexpected characters in the national number.",
                )
            if not country:
                country = ""
        else:
            if not country:
                return Result(
                    success=False,
                    error=(
                        "Numbers without '+' need --country (ISO region, "
                        "e.g. --country ES) to know which calling code to "
                        "apply."
                    ),
                )
            cc = REGION_CC[country]
            nsn = normalized
            trunk = TRUNK_PREFIX.get(cc, "0")
            if trunk and nsn.startswith(trunk):
                nsn = nsn[len(trunk) :]
            if not nsn.isdigit() or not nsn:
                return Result(
                    success=False,
                    error="The national number has no digits left after the trunk prefix.",
                )

        name = COUNTRY_NAMES.get(cc, "unknown region")
        lengths = NSN_LENGTHS.get(cc)
        possible: bool | None = None
        if lengths:
            possible = len(nsn) in lengths

        kind = match_type(cc, nsn)
        trunk = TRUNK_PREFIX.get(cc, "0")

        lines: list[str] = []
        lines.append(f"Phone number analysis (offline): {raw.strip()}")
        lines.append(f"  Normalized:  +{cc}{nsn}")
        lines.append(f"  Country:     {name} (calling code +{cc})")
        if lengths:
            listed = ", ".join(str(n) for n in lengths)
            if possible:
                lines.append(
                    f"  National #:  {nsn} ({len(nsn)} digits) — possible "
                    f"length for +{cc} ({listed})"
                )
            else:
                lines.append(
                    f"  National #:  {nsn} ({len(nsn)} digits) — NOT a "
                    f"possible length for +{cc} (valid: {listed})"
                )
        else:
            lines.append(
                f"  National #:  {nsn} ({len(nsn)} digits) — no length data "
                f"for +{cc}"
            )
        if kind:
            label, prefix = kind
            lines.append(f"  Type:        {label} (NSN prefix {prefix!r})")
        else:
            lines.append(
                "  Type:        unknown (prefix not in the curated table)"
            )
        if cc in NON_GEO_CODES:
            lines.append(
                "  Note:        non-geographic entity (satellite/premium/"
                "international network), not a country."
            )
        elif cc == "1":
            lines.append(
                "  Note:        NANP: the region (US/CA/...) cannot be derived "
                "from the number alone."
            )
        if possible is not False:
            # Some plans (Italy) keep the trunk zero inside the NSN.
            dial = nsn if (trunk and nsn.startswith(trunk)) else f"{trunk}{nsn}"
            lines.append(f"  National:    dial as {dial} from within {name}")

        lines.append("")
        lines.append("Honesty notes:")
        lines.append(
            "  - 'possible' only means the length matches the national plan; "
            "it does not prove the number is assigned to anyone."
        )
        lines.append(
            "  - The type comes from a coarse 1-2 digit prefix table; "
            "'unknown' means the prefix is not curated, not that the number "
            "is invalid."
        )
        lines.append(
            "  - Fully offline: no carrier lookup, no subscriber identity, "
            "no geolocation."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "normalized": f"+{cc}{nsn}",
                "country_code": cc,
                "country": name,
                "nsn": nsn,
                "length": len(nsn),
                "possible": possible,
                "type": kind[0] if kind else "unknown",
                "trunk": trunk,
            },
        )
