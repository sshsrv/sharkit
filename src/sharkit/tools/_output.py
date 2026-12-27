"""Noise filtering for external tools and a clean alternate result field.

External CLIs are useful but chatty: ASCII banners, update checks, donation
pleas and Python tracebacks all end up in the captured ``data.result``. This
module provides a conservative line filter that keeps findings while dropping
that boilerplate.

Compatibility matters: the historical raw text stays in ``data.result`` and
the filtered version is added as ``data.clean_result``. The CLI exposes it via
``--clean``; callers using ``--json``/MCP get both fields.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
_ART_CHARS = set(" ▄▀█▓▒░▌▐╔╗╚╝═║┌┐└┘├┤┬┴┼─=+*#_/~\\|<>")
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)

_NOISE_MARKERS = (
    "db auto-update",
    "database updated successfully",
    "checking for updates",
    "sites list is up to date",
    "starting a search on top",
    "you can run search by full list",
    "too many errors of type",
    "support maigret",
    "patreon.com/soxoj",
    "donate on patreon",
    "don’t just collect data",
    "don't just collect data",
    "trust me, i'm stealthy",
    "by lucas antoniaci",
    "try osintsearch",
    "go deeper than a username",
    "search completed with",
    "check completed in",
    "enumerating accounts with email",
    "enumerating accounts with username",
    "username_available.json",
    "unique-username/username-attempt-unauthed",
    "missing credentials",
    "site-packages/",
    "xmlparsedashtmlwarning",
    "traceback (most recent call last)",
    "warnings.warn",
    "assuming this really is an xml document",
    "to parse this document as xml",
    "if you want or need to use an html parser",
    "this warning go away by filtering it",
    "for more information see",
)

# Compared against the already-stripped line, so no leading indentation.
_NOISE_PREFIXES = (
    "file \"",
    "soup = beautifulsoup",
    "lang = beautifulsoup",
    "from bs4 import",
    "import warnings",
    "warnings.filterwarnings",
    "assuming this",
    "if you want",
    "to parse this",
    "for more information",
    "the firewall is a suggestion",
)
_KEEP_PREFIXES = ("[+]", "[✔]", "✔", "⭕", "⚠", "[!]", "[x]")


def is_noise_line(line: str) -> bool:
    """Return True for a line that is banner/update/traceback boilerplate."""
    text = _ANSI_RE.sub("", line).strip()
    if not text:
        return True
    lowered = text.lower()
    if any(marker in lowered for marker in _NOISE_MARKERS):
        return True
    if lowered.startswith(_NOISE_PREFIXES):
        return True
    # Pure ASCII-art banners: long lines made only of block/box characters.
    chars = set(text)
    if len(text) >= 12 and chars and chars <= _ART_CHARS:
        return True
    # Progress noise from the aggregators ("[*] Searching Crtsh.").
    return lowered.startswith("[*] ") and any(
        word in lowered for word in ("searching ", "checking ", "starting ", "db auto")
    )


def clean_external_text(text: str) -> str:
    """Return *text* without banners, progress chatter and tracebacks."""
    kept: list[str] = []
    blank = False
    for raw in text.splitlines():
        line = _ANSI_RE.sub("", raw).rstrip()
        if not line.strip():
            # Collapse blank runs; findings stay grouped and readable.
            blank = bool(kept)
            continue
        if is_noise_line(line):
            continue
        if blank and kept:
            kept.append("")
            blank = False
        kept.append(line)
    # Keep a single trailing newline at most (report text convention).
    return "\n".join(kept).strip("\n")


def count_findings(text: str) -> int:
    """Cheap heuristic used by aggregators to score a cleaned external run."""
    count = 0
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(_KEEP_PREFIXES) or _URL_RE.search(stripped):
            count += 1
    return count


def add_clean_result(data: dict[str, object]) -> dict[str, object]:
    """Add ``clean_result`` to a captured result without touching ``result``."""
    raw = data.get("result")
    if not isinstance(raw, str):
        return data
    cleaned = clean_external_text(raw)
    data.setdefault("clean_result", cleaned)
    data.setdefault("findings", count_findings(cleaned))
    return data


def cleaned_lines(lines: Iterable[str]) -> Iterable[str]:
    """Filter a stream of lines (used by the REPL renderer path)."""
    for line in lines:
        if not is_noise_line(line):
            yield line
