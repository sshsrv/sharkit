from __future__ import annotations

import re

from sharkit.tools._eudata import EU_PLATES, PLATE_COUNTRY_ALIASES
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

_SEPARATORS_RE = re.compile(r"[^0-9A-Za-z]")
_WORD_RE = re.compile(r"[^0-9A-Za-z]+")

# Strip codes of the current 27 EU members (EST/IRL/FIN are the codes printed
# on the plates themselves). UK/GB and Norway are intentionally not here.
_EU = frozenset(
    {
        "A", "B", "BG", "CY", "CZ", "D", "DK", "E", "EST", "F", "FIN", "GR",
        "H", "HR", "I", "IRL", "L", "LT", "LV", "M", "NL", "P", "PL", "RO",
        "S", "SK", "SI",
    }
)
# EU plus the EEA members (Iceland, Liechtenstein, Norway).
_EEA = _EU | frozenset({"IS", "LI", "NO"})

CANDIDATE_LIMIT = 6


def compact(value: str) -> str:
    """Uppercase and drop separators (``AB-123-AB`` -> ``AB123AB``)."""
    return _SEPARATORS_RE.sub("", value).upper()


def resolve_country(value: str) -> str | None:
    """Map an ISO code, strip code or country name to a strip code."""
    key = value.strip().upper()
    if not key:
        return None
    return PLATE_COUNTRY_ALIASES.get(key, key)


def matches(text: str, strip_code: str) -> list[str]:
    """Every documented pattern of ``strip_code`` that fits ``text``."""
    _, patterns = EU_PLATES[strip_code]
    return [pattern for pattern in patterns if re.fullmatch(pattern, text)]


def leading_token(raw: str) -> tuple[str, str] | None:
    """Split a leading strip code off the number (``E 1234 ABC``).

    Returns ``(strip code, registration number)``. The leading token is only
    treated as a strip code when another token follows it, so plain plates
    like ``AB123CD`` (a single token) are never misread.
    """
    tokens = [token for token in _WORD_RE.split(raw) if token]
    if len(tokens) < 2:
        return None
    code = tokens[0].upper()
    if code not in EU_PLATES:
        return None
    return code, compact("".join(tokens[1:]))


def candidates(text: str) -> list[str]:
    """Countries whose documented shape fits ``text`` (deduplicated by name)."""
    names: list[str] = []
    for code in EU_PLATES:
        if matches(text, code):
            name = EU_PLATES[code][0]
            if name not in names:
                names.append(name)
    return names


class PlateEuTool(Tool):
    metadata = ToolMetadata(
        name="plate_eu",
        description="Identify a European plate's country",
        category="osint.recon.vehicles",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#3498DB",
        examples=["sharkit run plate_eu --plate 1234BCD"],
        tags=["vehicle", "license-plate", "europe", "plate"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "plate": OptionDefinition(
                name="plate",
                description="Plate to analyse (the EU strip code may be included)",
                required=True,
            ),
            "country": OptionDefinition(
                name="country",
                description="Expected country: ISO code (ES, DE), strip code (E, D) or name",
                required=False,
                default=None,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("plate") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'plate' is required.")

        expected_raw = (context.options.get("country") or "").strip()
        expected = resolve_country(expected_raw) if expected_raw else None
        if expected_raw and expected not in EU_PLATES:
            return Result(
                success=False,
                error=(
                    f"Country {expected_raw!r} is not in the format table "
                    f"({len(EU_PLATES)} European countries are covered)."
                ),
            )

        band = leading_token(raw)
        # The registration number is what gets shape-checked: everything after
        # the strip code when one is present, the whole input otherwise.
        subject = band[1] if band else compact(raw)
        text = subject

        lines = [f"Plate:   {raw.strip()}", f"Compact: {text}"]
        valid = True
        strip_code = band[0] if band else ""

        if band is not None:
            code = band[0]
            name = EU_PLATES[code][0]
            lines.append(f"Strip:   {code} = {name} (leading token)")
            if expected is not None and code != expected:
                lines.append(
                    f"Warning: strip says {code} but --country says "
                    f"{expected} ({EU_PLATES[expected][0]})"
                )

        if expected is not None:
            name, patterns = EU_PLATES[expected]
            found = matches(subject, expected)
            lines.append(f"Country: {name} ({expected}) - as given by the caller")
            if found:
                lines.append(f"Format:  matches {found[0]}")
            else:
                valid = False
                lines.append("Format:  does not match any documented shape")
                lines.append(f"Shapes:  {', '.join(patterns)}")
                other = candidates(subject)
                if other:
                    lines.append(f"Looks like: {', '.join(other[:CANDIDATE_LIMIT])}")
        elif strip_code:
            name = EU_PLATES[strip_code][0]
            found = matches(subject, strip_code)
            if found:
                lines.append(f"Country: {name} ({strip_code}) - confirmed by strip + shape")
                lines.append(f"Format:  matches {found[0]}")
            else:
                valid = False
                lines.append(f"Country: {name} ({strip_code}) - strip only, shape mismatch")
                lines.append(f"Shapes:  {', '.join(EU_PLATES[strip_code][1])}")
                other = candidates(subject)
                if other:
                    lines.append(f"Looks like: {', '.join(other[:CANDIDATE_LIMIT])}")
                lines.append("Hint:    check the number, the strip code may be wrong")
        else:
            names = candidates(text)
            if names:
                shown = names[:CANDIDATE_LIMIT]
                lines.append(f"Candidates: {', '.join(shown)}")
                if len(names) > CANDIDATE_LIMIT:
                    lines.append(f"          + {len(names) - CANDIDATE_LIMIT} more")
                lines.append(
                    "Format:  shape shared by several countries (pass --country to test one)"
                )
            else:
                valid = False
                lines.append("Country: no documented shape matches")
                lines.append(
                    "Hint:    pass --country <ISO|strip code> to test one country"
                )

        region_code = expected or strip_code or ""
        lines.append(f"Region:  {_region(region_code)}")
        lines.append(f"Valid:   {'yes' if valid else 'no'}")
        lines.append(
            "Note:    heuristic shape matching: several countries issue the same "
            "shape, so this narrows the origin down but does not prove it."
        )
        return Result(success=True, data={"result": "\n".join(lines), "valid": valid})


def _region(strip_code: str) -> str:
    if not strip_code:
        return "unknown"
    if strip_code in _EU:
        return "European Union"
    if strip_code in _EEA:
        return "European Economic Area"
    return "Europe (outside the EU/EEA)"
