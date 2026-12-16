from __future__ import annotations

import re

from sharkit.tools._esdata import (
    CIF_CONTROL_LETTERS,
    CIF_DIGIT_ONLY_KEYS,
    CIF_LETTER_ONLY_KEYS,
    NIE_PREFIX_VALUE,
    NIF_ENTITY_KEYS,
    NIF_LETTERS,
)
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MODES = ("auto", "dni", "nie", "cif")

_NON_ALNUM_RE = re.compile(r"[^0-9A-Za-z]")

NOTE = "Offline check of the document structure/letter only: no registry is queried."


def compact(value: str) -> str:
    """Uppercase and drop every separator (``12.345.678-Z`` -> ``12345678Z``)."""
    return _NON_ALNUM_RE.sub("", value).upper()


def dni_letter(digits: str) -> str:
    """Control letter of a Spanish DNI: ``int(digits) % 23`` into the table."""
    return NIF_LETTERS[int(digits) % 23]


def nie_letter(body: str) -> str:
    """Control letter of a NIE: X/Y/Z map to 0/1/2 and the DNI rule applies."""
    digits = NIE_PREFIX_VALUE[body[0]] + body[1:]
    return NIF_LETTERS[int(digits) % 23]


def cif_control(body: str) -> tuple[int, str]:
    """Control character of a CIF: Luhn-style sum over the seven digits.

    Positions 1/3/5/7 (odd, 1-indexed) are doubled and reduced to one digit,
    the rest are added as-is; control = (10 - total mod 10) mod 10, rendered
    either as that digit or as its letter from ``JABCDEFGHI``.
    """
    total = 0
    for index, char in enumerate(body):
        digit = int(char)
        if index % 2 == 0:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    control = (10 - total % 10) % 10
    return control, CIF_CONTROL_LETTERS[control]


def _is_dni(text: str) -> bool:
    return len(text) in (8, 9) and text[:8].isdigit()


def _is_nie(text: str) -> bool:
    # Length 8 = the control letter is missing (calculator mode).
    return (
        len(text) in (8, 9)
        and text[0] in NIE_PREFIX_VALUE
        and text[1:8].isdigit()
        and (len(text) == 8 or text[8].isalpha())
    )


def _is_cif(text: str) -> bool:
    # Length 8 = the control character is missing (calculator mode).
    return (
        len(text) in (8, 9)
        and text[0] in NIF_ENTITY_KEYS
        and text[1:8].isdigit()
        and (len(text) == 8 or text[8].isalnum())
    )


def detect_type(text: str, forced: str) -> str | None:
    """Classify a compacted document; ``forced`` must match its shape."""
    checks = {"dni": _is_dni, "nie": _is_nie, "cif": _is_cif}
    if forced != "auto":
        check = checks.get(forced)
        return forced if check is not None and check(text) else None
    for kind in ("nie", "cif", "dni"):
        if checks[kind](text):
            return kind
    return None


class DniCheckTool(Tool):
    metadata = ToolMetadata(
        name="dni_check",
        description="Validate a Spanish DNI/NIE/CIF",
        category="osint.recon.documents",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        examples=[
            "sharkit run dni_check --document example",
            "sharkit run dni_check --document example --type example",
        ],
        tags=["dni", "spain", "identity", "document"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "document": OptionDefinition(
                name="document",
                description="DNI, NIE or CIF to check (separators are ignored)",
                required=True,
            ),
            "type": OptionDefinition(
                name="type",
                description="Document type to assume",
                required=False,
                default="auto",
                choices=list(MODES),
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = context.options.get("document") or ""
        if not raw.strip():
            return Result(success=False, error="Option 'document' is required.")

        mode = (context.options.get("type") or "auto").strip().lower()
        text = compact(raw)
        kind = detect_type(text, mode)
        if kind is None:
            return Result(
                success=False,
                error=(
                    f"{raw!r} does not look like a Spanish document. Expected a DNI "
                    "(8 digits + letter), a NIE (X/Y/Z + 7 digits + letter) or a "
                    "CIF (entity letter + 7 digits + control)."
                ),
            )

        lines = [f"Document: {text}", f"Type:     {self._label(kind)}"]
        valid = False
        computed: str | None = None

        if kind == "dni":
            digits = text[:8]
            expected = dni_letter(digits)
            given = text[8:9]
            lines.append("Format:   8 digits + control letter (módulo 23)")
            lines.append(f"Expected: {digits}{expected}")
            valid = bool(given) and given == expected
            if not given:
                computed = digits + expected
                lines.append("Given:    (missing - calculator mode)")
            else:
                lines.append(f"Given:    {digits}{given}")
            lines.append(f"Letter:   {digits} mod 23 -> {NIF_LETTERS.index(expected)} = {expected}")

        elif kind == "nie":
            body = text[:8]
            expected = nie_letter(body)
            given = text[8:9]
            lines.append("Format:   X/Y/Z + 7 digits + control letter")
            lines.append(f"Expected: {body}{expected}")
            valid = bool(given) and given == expected
            if not given:
                computed = body + expected
                lines.append("Given:    (missing - calculator mode)")
            else:
                lines.append(f"Given:    {body}{given}")
            mapped = NIE_PREFIX_VALUE[body[0]] + body[1:]
            lines.append(
                f"Letter:   {body[0]}->{NIE_PREFIX_VALUE[body[0]]}, "
                f"{mapped} mod 23 = {expected}"
            )

        else:
            key, body = text[0], text[1:8]
            given = text[8:9]
            control, letter = cif_control(body)
            entity = NIF_ENTITY_KEYS.get(key)
            lines.append("Format:   entity letter + 7 digits + control")
            if entity is None:
                lines.append(f"Entity:   unknown key {key!r}")
                lines.append(
                    "Expected: "
                    f"{key}{body}{control} or {key}{body}{letter}"
                )
                valid = False
            else:
                lines.append(f"Entity:   {key} = {entity}")
                if key in CIF_LETTER_ONLY_KEYS:
                    allowed = {letter}
                    rule = "letter required for this key"
                elif key in CIF_DIGIT_ONLY_KEYS:
                    allowed = {str(control)}
                    rule = "digit required for this key"
                else:
                    allowed = {str(control), letter}
                    rule = "either digit or letter"
                lines.append(f"Control:  digit {control} / letter {letter} ({rule})")
                if key in CIF_DIGIT_ONLY_KEYS:
                    lines.append(f"Expected: {key}{body}{control}")
                elif key in CIF_LETTER_ONLY_KEYS:
                    lines.append(f"Expected: {key}{body}{letter}")
                else:
                    lines.append(f"Expected: {key}{body}{letter} (or {control} as digit)")
                if given:
                    lines.append(f"Given:    {text}")
                else:
                    primary = letter if letter in allowed else str(control)
                    computed = key + body + primary
                    lines.append("Given:    (missing - calculator mode)")
                valid = bool(given) and given in allowed

        if computed:
            # The control character was missing and this tool computed it, so
            # the completed document is valid by construction.
            valid = True
            lines.append(f"Computed: {computed}")
            lines.append("Valid:    yes (control character computed from the number)")
        else:
            lines.append(f"Valid:    {'yes' if valid else 'no'}")
        lines.append(NOTE)

        data: dict[str, object] = {"result": "\n".join(lines), "valid": valid, "type": kind}
        if computed:
            data["computed"] = computed
        return Result(success=True, data=data)

    @staticmethod
    def _label(kind: str) -> str:
        labels = {
            "dni": "DNI / NIF of a natural person",
            "nie": "NIE (foreigner identity number)",
            "cif": "NIF of a legal entity (former CIF)",
        }
        return labels[kind]
