"""European reference data shared by the plate and IBAN tools.

Not a tool module: files starting with ``_`` are skipped by the loader.

Sources (both public and static, so the tools stay offline):
- country strip codes and national plate shapes: Wikipedia, "European
  vehicle registration plate";
- IBAN country names and BBAN structure: the SWIFT IBAN registry
  (``n!n`` / ``n!a`` / ``n!c`` field notation).
"""

from __future__ import annotations

import re

# --- Matrículas europeas -----------------------------------------------------

# Strip code -> (country, tuple of patterns). Patterns are applied to the
# *compact* form of the plate (upper case, separators removed) and describe
# the shape actually issued today; several countries share a shape, which is
# why the tool reports every match instead of a single guess.
EU_PLATES: dict[str, tuple[str, tuple[str, ...]]] = {
    "A": ("Austria", (r"^[A-Z]{1,3}\d{1,5}$", r"^[A-Z]{1,3}\d{1,5}[A-Z]{1,2}$")),
    "AL": ("Albania", (r"^[A-Z]{2}\d{4}[A-Z]$",)),
    "B": ("Belgium", (r"^\d{1,3}[A-Z]{3}\d{1,3}$", r"^[A-Z]{3}\d{3}$", r"^\d{3}[A-Z]{3}$")),
    "BA": ("Bosnia and Herzegovina", (r"^[A-Z]{2}\d{5}[A-Z]$",)),
    "BG": ("Bulgaria", (r"^[A-Z]{1,2}\d{4}[A-Z]{1,2}$",)),
    "CH": ("Switzerland", (r"^[A-Z]{1,2}\d{4,6}$",)),
    "CY": ("Cyprus", (r"^[A-Z]{3}\d{3}$",)),
    "CZ": ("Czechia", (r"^\d[A-Z]{2}\d{4}$", r"^[A-Z]{3}\d{4}$")),
    "D": ("Germany", (r"^[A-Z]{2,5}\d{1,4}E?$", r"^[A-Z]{1,3}\d{4,5}$")),
    "DK": ("Denmark", (r"^[A-Z]{2}\d{5}$",)),
    "E": (
        "Spain",
        (
            r"^\d{4}[BCDFGHJKLMNPRTVWXYZ]{3}$",
            r"^[A-Z]{1,2}\d{4}[A-Z]{1,2}$",
            r"^[A-Z]{1,3}\d{4,6}$",
        ),
    ),
    "EE": ("Estonia", (r"^\d{3}[A-Z]{3}$",)),
    "F": ("France", (r"^[A-Z]{2}\d{3}[A-Z]{2}$", r"^\d{4}[A-Z]{3}\d{2}?$")),
    "FIN": ("Finland", (r"^[A-Z]{3}\d{3}$",)),
    "GB": ("United Kingdom", (r"^[A-Z]{2}\d{2}[A-Z]{3}$",)),
    "GR": ("Greece", (r"^[A-Z]{2,3}\d{4}$",)),
    "H": ("Hungary", (r"^[A-Z]{3}\d{3}$", r"^[A-Z]{4}\d{3}$")),
    "HR": ("Croatia", (r"^[A-Z]{2}\d{4}[A-Z]{2}$",)),
    "I": ("Italy", (r"^[A-Z]{2}\d{3}[A-Z]{2}$",)),
    "IRL": ("Ireland", (r"^\d{3}[A-Z]{2}\d{5}$",)),
    "IS": ("Iceland", (r"^[A-Z]{2}\d{3}$",)),
    "L": ("Luxembourg", (r"^[A-Z]{2}\d{4}$", r"^[A-Z]\d{4}$")),
    "LI": ("Liechtenstein", (r"^FL\d{5}$",)),
    "LT": ("Lithuania", (r"^[A-Z]{3}\d{3}$",)),
    "LV": ("Latvia", (r"^[A-Z]{2}\d{4}$",)),
    "M": ("Malta", (r"^[A-Z]{3}\d{3}$",)),
    "N": ("Norway", (r"^[A-Z]{2}\d{5}$",)),
    "NL": (
        "Netherlands",
        (
            r"^[A-Z]{2}\d{2}[A-Z]{2}$",
            r"^\d{2}[A-Z]{2}\d{2}$",
            r"^\d{4}[A-Z]{2}$",
            r"^[A-Z]{2}\d{4}$",
            r"^[A-Z]{3}\d{2}[A-Z]$",
        ),
    ),
    "P": (
        "Portugal",
        (
            r"^[A-Z]{2}\d{2}[A-Z]{2}$",
            r"^\d{2}[A-Z]{2}\d{2}$",
            r"^\d{4}[A-Z]{2}$",
            r"^[A-Z]{2}\d{4}$",
        ),
    ),
    "PL": ("Poland", (r"^[A-Z]{3}\d{2}[A-Z]{2}$", r"^[A-Z]{3}\d{4}$")),
    "RO": ("Romania", (r"^[A-Z]{2}\d{2}[A-Z]{3}$", r"^[A-Z]\d{3}[A-Z]{3}$")),
    "RS": ("Serbia", (r"^[A-Z]{2}\d{3}[A-Z]{2}$",)),
    "S": ("Sweden", (r"^[A-Z]{3}\d{2}[A-Z]$",)),
    "SK": ("Slovakia", (r"^[A-Z]{3}\d{2}[A-Z]{2}$", r"^[A-Z]{2}\d{3}[A-Z]{2}$")),
    "SI": ("Slovenia", (r"^[A-Z]{2}\d{2}[A-Z]{3}$", r"^[A-Z]{2}\d{3}[A-Z]{2}$")),
    "TR": ("Turkey", (r"^\d{2}[A-Z]{1,3}\d{2,4}$",)),
    "UA": ("Ukraine", (r"^[A-Z]{1,2}\d{4}[A-Z]{1,2}$",)),
    "UK": ("United Kingdom", (r"^[A-Z]{2}\d{2}[A-Z]{3}$",)),
}

# ISO 3166 alpha-2 (or the name the user types) -> strip code on the plate.
PLATE_COUNTRY_ALIASES: dict[str, str] = {
    "ES": "E",
    "E": "E",
    "DE": "D",
    "D": "D",
    "FR": "F",
    "F": "F",
    "IT": "I",
    "I": "I",
    "PT": "P",
    "P": "P",
    "GB": "UK",
    "UK": "UK",
    "GR": "GR",
    "EL": "GR",
    "FI": "FIN",
    "FIN": "FIN",
    "IE": "IRL",
    "IRL": "IRL",
    "SE": "S",
    "S": "S",
    "NO": "N",
    "N": "N",
    "SI": "SI",
    "SLO": "SI",
    "RS": "RS",
    "SRB": "RS",
    "ME": "BA",
    "BA": "BA",
    "BIH": "BA",
    "NL": "NL",
    "BE": "B",
    "B": "B",
    "AT": "A",
    "A": "A",
    "LU": "L",
    "L": "L",
    "MT": "M",
    "M": "M",
    "EE": "EE",
    "EST": "EE",
    "LV": "LV",
    "LT": "LT",
    "CZ": "CZ",
    "SK": "SK",
    "HU": "H",
    "H": "H",
    "RO": "RO",
    "BG": "BG",
    "HR": "HR",
    "CY": "CY",
    "IS": "IS",
    "LI": "LI",
    "CH": "CH",
    "TR": "TR",
    "UA": "UA",
    "AL": "AL",
    "NORTH MACEDONIA": "NMK",
    "MK": "NMK",
    "NMK": "NMK",
    "MONTENEGRO": "MNE",
    "MNE": "MNE",
    "RU": "RUS",
    "RUS": "RUS",
    "BELARUS": "BY",
    "BY": "BY",
    "MOLDOVA": "MD",
    "MD": "MD",
    "GEORGIA": "GE",
    "GE": "GE",
    "ANDORRA": "AND",
    "AND": "AND",
    "MONACO": "MC",
    "MC": "MC",
    "SAN MARINO": "RSM",
    "RSM": "RSM",
    "VATICAN": "V",
    "V": "V",
    "SPAIN": "E",
    "ESPAÑA": "E",
    "ESPANA": "E",
    "GERMANY": "D",
    "ALEMANIA": "D",
    "FRANCE": "F",
    "ITALY": "I",
    "ITALIA": "I",
    "PORTUGAL": "P",
    "UNITED KINGDOM": "UK",
    "REINO UNIDO": "UK",
    "NETHERLANDS": "NL",
    "PAÍSES BAJOS": "NL",
    "PAISES BAJOS": "NL",
    "HOLANDA": "NL",
    "BELGIUM": "B",
    "BÉLGICA": "B",
    "BELGICA": "B",
    "AUSTRIA": "A",
    "SWITZERLAND": "CH",
    "SUIZA": "CH",
    "SWEDEN": "S",
    "SUECIA": "S",
    "NORWAY": "N",
    "NORUEGA": "N",
    "DENMARK": "DK",
    "DINAMARCA": "DK",
    "FINLAND": "FIN",
    "POLAND": "PL",
    "POLONIA": "PL",
    "GREECE": "GR",
    "GRECIA": "GR",
    "IRELAND": "IRL",
    "IRLANDA": "IRL",
    "ROMANIA": "RO",
    "HUNGARY": "H",
    "HUNGRÍA": "H",
    "HUNGRIA": "H",
    "CZECHIA": "CZ",
    "CZECH REPUBLIC": "CZ",
    "REPUBLICA CHECA": "CZ",
    "SLOVAKIA": "SK",
    "ESLOVAQUIA": "SK",
    "CROATIA": "HR",
    "CROACIA": "HR",
    "SLOVENIA": "SI",
    "ESLOVENIA": "SI",
    "ESTONIA": "EE",
    "LATVIA": "LV",
    "LITHUANIA": "LT",
    "LITUANIA": "LT",
    "BULGARIA": "BG",
    "CYPRUS": "CY",
    "CHIPRE": "CY",
    "MALTA": "M",
    "ICELAND": "IS",
    "ISLANDIA": "IS",
    "LIECHTENSTEIN": "LI",
    "LUXEMBOURG": "L",
    "LUXEMBURGO": "L",
    "TURKEY": "TR",
    "TURQUÍA": "TR",
    "TURQUIA": "TR",
    "UKRAINE": "UA",
    "UCRANIA": "UA",
    "ALBANIA": "AL",
}

# --- IBAN -------------------------------------------------------------------

# ISO country code -> (English name, BBAN structure as published in the SWIFT
# IBAN registry: ``4!n`` = four digits, ``!a`` = letters, ``!c`` = alnum).
IBAN_COUNTRIES: dict[str, tuple[str, str]] = {
    "AD": ("Andorra", "4!n4!n12!c"),
    "AL": ("Albania", "8!n16!c"),
    "AT": ("Austria", "5!n11!n"),
    "AZ": ("Azerbaijan", "4!a20!c"),
    "BA": ("Bosnia and Herzegovina", "3!n3!n8!n2!n"),
    "BE": ("Belgium", "3!n7!n2!n"),
    "BG": ("Bulgaria", "4!a4!n2!n8!c"),
    "BY": ("Belarus", "4!c4!n16!c"),
    "CH": ("Switzerland", "5!n12!c"),
    "CY": ("Cyprus", "3!n5!n16!c"),
    "CZ": ("Czechia", "4!n16!n"),
    "DE": ("Germany", "8!n10!n"),
    "DK": ("Denmark", "4!n9!n1!n"),
    "EE": ("Estonia", "2!n14!n"),
    "ES": ("Spain", "4!n4!n1!n1!n10!n"),
    "FI": ("Finland", "3!n11!n"),
    "FO": ("Faroe Islands", "4!n9!n1!n"),
    "FR": ("France", "5!n5!n11!c2!n"),
    "GB": ("United Kingdom", "4!a6!n8!n"),
    "GE": ("Georgia", "2!a16!n"),
    "GI": ("Gibraltar", "4!a15!c"),
    "GR": ("Greece", "3!n4!n16!c"),
    "HR": ("Croatia", "7!n10!n"),
    "HU": ("Hungary", "3!n4!n1!n15!n1!n"),
    "IE": ("Ireland", "4!a6!n8!n"),
    "IS": ("Iceland", "4!n2!n6!n10!n"),
    "IT": ("Italy", "1!a5!n5!n12!c"),
    "KZ": ("Kazakhstan", "3!n13!c"),
    "LI": ("Liechtenstein", "5!n12!c"),
    "LT": ("Lithuania", "5!n11!n"),
    "LU": ("Luxembourg", "3!n13!c"),
    "LV": ("Latvia", "4!a13!c"),
    "MC": ("Monaco", "5!n5!n11!c2!n"),
    "MD": ("Moldova", "2!c18!c"),
    "ME": ("Montenegro", "3!n13!n2!n"),
    "MK": ("North Macedonia", "3!n10!c2!n"),
    "MT": ("Malta", "4!a5!n18!c"),
    "NL": ("Netherlands", "4!a10!n"),
    "NO": ("Norway", "4!n6!n1!n"),
    "PL": ("Poland", "8!n16!n"),
    "PT": ("Portugal", "4!n4!n11!n2!n"),
    "RO": ("Romania", "4!a16!c"),
    "RS": ("Serbia", "3!n13!n2!n"),
    "RU": ("Russia", "9!n5!n15!c"),
    "SE": ("Sweden", "3!n16!n1!n"),
    "SI": ("Slovenia", "5!n8!n2!n"),
    "SK": ("Slovakia", "4!n6!n10!n"),
    "SM": ("San Marino", "1!a5!n5!n12!c"),
    "TR": ("Turkey", "5!n1!n16!c"),
    "UA": ("Ukraine", "6!n19!c"),
    "VA": ("Holy See", "3!n15!n"),
}

_FIELD_RE = re.compile(r"(\d+)!([nac])")
_FIELD_CLASSES = {"n": r"\d", "a": "[A-Z]", "c": "[A-Za-z0-9]"}


def _fields(spec: str) -> list[tuple[int, str]]:
    """Split a SWIFT BBAN structure (``4!n4!n1!n1!n10!n``) into (count, kind)."""
    fields = [(int(count), kind) for count, kind in _FIELD_RE.findall(spec)]
    if not fields or "".join(f"{c}!{k}" for c, k in fields) != spec:
        raise ValueError(f"Unknown IBAN field {spec!r}")
    return fields


def bban_pattern(spec: str) -> re.Pattern[str]:
    """Compile a SWIFT BBAN structure to a regex matching the whole BBAN."""
    parts = [f"{_FIELD_CLASSES[kind]}{{{count}}}" for count, kind in _fields(spec)]
    return re.compile("".join(parts))


def bban_length(spec: str) -> int:
    """Number of BBAN characters implied by a SWIFT structure."""
    return sum(count for count, _ in _fields(spec))
