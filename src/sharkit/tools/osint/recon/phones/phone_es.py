from __future__ import annotations

import re

from sharkit.tools._esdata import PHONE_PROVINCE_PREFIXES, PHONE_SPECIAL_PREFIXES
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MODES = ("auto", "mobile", "landline", "special")

_NON_DIGITS_RE = re.compile(r"[^0-9+]")

# Short national numbers worth recognising (Ministerio del Interior / CNMC).
SHORT_NUMBERS: dict[str, str] = {
    "112": "Emergencias (Europe)",
    "016": "Atención a víctimas de violencia de género (free and anonymous)",
    "061": "Emergencias sanitarias / ambulancias",
    "062": "Guardia Civil",
    "091": "Policía Nacional",
    "092": "Policía Local",
    "1909": "Operator customer service (from a landline)",
}

# Dialling codes most likely to show up in a Spanish investigation.
IDD_CODES: dict[str, str] = {
    "34": "Spain",
    "351": "Portugal",
    "33": "France",
    "44": "United Kingdom",
    "49": "Germany",
    "39": "Italy",
    "31": "Netherlands",
    "32": "Belgium",
    "41": "Switzerland",
    "43": "Austria",
    "46": "Sweden",
    "47": "Norway",
    "45": "Denmark",
    "358": "Finland",
    "353": "Ireland",
    "30": "Greece",
    "352": "Luxembourg",
    "354": "Iceland",
    "370": "Lithuania",
    "371": "Latvia",
    "372": "Estonia",
    "48": "Poland",
    "420": "Czechia",
    "421": "Slovakia",
    "385": "Croatia",
    "386": "Slovenia",
    "381": "Serbia",
    "382": "Montenegro",
    "389": "North Macedonia",
    "355": "Albania",
    "387": "Bosnia and Herzegovina",
    "40": "Romania",
    "359": "Bulgaria",
    "380": "Ukraine",
    "375": "Belarus",
    "373": "Moldova",
    "7": "Russia / Kazakhstan",
    "90": "Turkey",
    "972": "Israel",
    "971": "United Arab Emirates",
    "966": "Saudi Arabia",
    "212": "Morocco",
    "213": "Algeria",
    "216": "Tunisia",
    "20": "Egypt",
    "1": "North America",
    "52": "Mexico",
    "54": "Argentina",
    "56": "Chile",
    "51": "Peru",
    "57": "Colombia",
    "55": "Brazil",
    "81": "Japan",
    "86": "China",
    "82": "South Korea",
    "91": "India",
    "61": "Australia",
    "64": "New Zealand",
    "63": "Philippines",
    "60": "Malaysia",
    "65": "Singapore",
    "62": "Indonesia",
}


def compact(value: str) -> str:
    """Keep digits (and a leading ``+``) so ``+34 612 345 678`` parses cleanly."""
    return _NON_DIGITS_RE.sub("", value).strip()


def split_idd(value: str) -> tuple[str | None, str]:
    """Split ``+``/``00`` prefixed input into (dialling code, national number)."""
    digits = value[1:] if value.startswith("+") else value
    if digits.startswith("00"):
        digits = digits[2:]
    for length in (3, 2, 1):
        code = digits[:length]
        if code in IDD_CODES:
            return code, digits[length:]
    return None, digits


def province_for(number: str) -> tuple[str, str] | None:
    """(canonical prefix, province) for a geographic number, longest match first.

    ``8xx`` numbers are the modern twin of the ``9xx`` block (81 -> 91), so the
    canonical form is looked up when the ``8xx`` one is not in the table.
    """
    candidates = [number]
    if number[:1] == "8":
        candidates.append("9" + number[1:])
    for candidate in candidates:
        for size in (3, 2):
            name = PHONE_PROVINCE_PREFIXES.get(candidate[:size])
            if name:
                return candidate[:size], name
    return None


class PhoneEsTool(Tool):
    metadata = ToolMetadata(
        name="phone_es",
        description="Classify a Spanish phone number",
        category="osint.recon.phones",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#1ABC9C",
        examples=[
            "sharkit run phone_es --number +34123456789",
            "sharkit run phone_es --number +34123456789 --type example",
        ],
        tags=["phone", "spain", "mobile", "landline"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "number": OptionDefinition(
                name="number",
                description="Number to analyse (with or without +34/0034)",
                required=True,
            ),
            "type": OptionDefinition(
                name="type",
                description="Expected kind of number",
                required=False,
                default="auto",
                choices=list(MODES),
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("number") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'number' is required.")
        expected = (context.options.get("type") or "auto").strip().lower()

        had_plus = raw.strip().startswith("+")
        text = compact(raw)
        if not text:
            return Result(success=False, error=f"{raw!r} contains no digits.")

        code, national = split_idd(text) if (had_plus or text.startswith("00")) else (None, text)

        lines = [f"Input:    {raw.strip()}"]
        if code is not None:
            lines.append(f"E.164:    +{code}{national}")
            lines.append(f"Country:  {IDD_CODES[code]} (dialling code {code})")
            if code != "34":
                lines.append(
                    "Note:     foreign number - Spanish rules below do not apply"
                )
                lines.append("Valid:    unknown (not a Spanish number)")
                lines.append(
                    "Offline analysis of the numbering plan: no lookup service is used."
                )
                return Result(
                    success=True,
                    data={"result": "\n".join(lines), "valid": True},
                )
            lines.append(f"National: {national}")
        elif len(national) == 11 and national.startswith("34"):
            lines.append(f"E.164:    +{national}")
            lines.append("Country:  Spain (dialling code 34)")
            national = national[2:]
            lines.append(f"National: {national}")
        else:
            lines.append(f"E.164:    +34{national}")

        number = national
        kind, detail, valid = self._classify(number)
        lines.append(f"Kind:     {kind}")
        for label, value in detail:
            lines.append(f"{label:<9} {value}")

        if expected != "auto":
            wanted = {
                "mobile": "mobile",
                "landline": "landline",
                "special": "special / premium rate",
            }
            ok = kind == wanted[expected]
            lines.append(
                f"Expected: {expected} -> "
                + ("match" if ok else f"MISMATCH (got {kind})")
            )
            valid = valid and ok

        lines.append(f"Valid:    {'yes' if valid else 'no'}")
        lines.append(
            "Offline analysis of the numbering plan (CNMC): "
            "no operator or holder lookup is performed."
        )
        return Result(
            success=True,
            data={"result": "\n".join(lines), "valid": valid, "kind": kind},
        )

    @staticmethod
    def _classify(number: str) -> tuple[str, list[tuple[str, str]], bool]:
        short = SHORT_NUMBERS.get(number)
        if short:
            return "short number", [("Number:", f"{number} = {short}")], True

        special = None
        for prefix in sorted(PHONE_SPECIAL_PREFIXES, key=len, reverse=True):
            if number.startswith(prefix) and len(number) >= len(prefix) + 3:
                special = prefix
                break
        if special:
            label, cost = PHONE_SPECIAL_PREFIXES[special]
            valid = len(number) == 9
            return (
                "special / premium rate",
                [("Prefix:", f"{special} = {label}"), ("Cost:", cost)],
                valid,
            )

        if len(number) != 9:
            return (
                "unknown",
                [("Digits:", f"{len(number)} (a Spanish number has 9)")],
                False,
            )

        if number[0] == "6":
            return (
                "mobile",
                [("Range:", "6xx - mobile (any operator, portable number)"),
                 ("Prefix:", "no geographic meaning")],
                True,
            )
        if number[0] == "7":
            if number[1] == "0":
                note, assigned = "700-709 personal numbering", True
            elif number[1] in "123":
                note, assigned = "710-739 mobile", True
            elif number[1] == "4" and number[2] in "01234":
                note, assigned = "740-744 mobile", True
            else:
                note, assigned = "745-799 is not assigned", False
            detail = [
                ("Range:", "7xx - mobile or personal numbering"),
                ("Prefix:", note),
            ]
            return "mobile", detail, assigned

        if number[0] in "89":
            if number[1] in "09":
                return (
                    "unknown",
                    [("Prefix:", f"{number[:3]} is not a geographic prefix")],
                    False,
                )
            found = province_for(number)
            if found is None:
                return (
                    "landline",
                    [
                        ("Prefix:", f"{number[:3]} (geographic landline)"),
                        ("Province:", "unknown prefix - not in the bundled table"),
                    ],
                    False,
                )
            matched, province = found
            detail = [
                ("Prefix:", f"{number[:len(matched)]} = {province}"),
                ("Subs:", number[len(matched) :]),
            ]
            if number[0] == "8":
                detail.append(("Old style:", f"8xx twin of the {matched} block"))
            return "landline", detail, True

        return (
            "unknown",
            [("Prefix:", f"{number[:3]} does not match a Spanish plan block")],
            False,
        )
