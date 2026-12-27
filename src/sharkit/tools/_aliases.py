"""Canonical option aliases shared by the CLI and the MCP bridge.

Users instinctively type ``--domain`` for a host tool, ``--username`` for a
query tool or ``--target`` for anything address-like. Instead of sprinkling
aliases over every tool's option schema (which would also change MCP input
schemas), the parser resolves a small, explicit alias table against the
options the selected tool actually declares.

An alias is only accepted when it resolves to exactly one declared option.
Ambiguous or genuinely unknown flags keep the existing hard error.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import TypeVar

_T = TypeVar("_T")

# alias -> candidate canonical option names, most specific first
OPTION_ALIASES: dict[str, tuple[str, ...]] = {
    "domain": ("host", "domain", "target", "query", "url"),
    "host": ("host", "domain", "target", "url", "query"),
    "query": ("query", "username", "identifier", "target", "domain", "url"),
    "username": ("username", "query", "identifier", "acct", "actor", "user"),
    "identifier": ("identifier", "username", "query", "target"),
    "target": ("target", "query", "domain", "host", "identifier", "url"),
    "url": ("url", "query", "domain", "host", "target"),
    "user": ("username", "user", "query", "acct", "actor"),
    "name": ("name", "username", "identifier", "query"),
}


def canonical_option(
    name: str, options_def: Mapping[str, object]
) -> str | None:
    """Resolve *name* to a declared option of *options_def*.

    Declared names always win. Otherwise the alias table is consulted; a
    candidate is usable only when the tool declares it. Multiple candidates
    remain ambiguous and are rejected rather than guessed.
    """
    if name in options_def:
        return name
    candidates = OPTION_ALIASES.get(name, ())
    present = {candidate for candidate in candidates if candidate in options_def}
    if len(present) == 1:
        return next(iter(present))
    return None


def canonicalize_options(
    values: Mapping[str, _T], options_def: Mapping[str, object]
) -> dict[str, _T]:
    """Rewrite alias keys to canonical names without clobbering real values.

    Explicitly declared names are applied first, so ``--host x --domain y``
    keeps ``x`` for a tool that declares ``host``.
    """
    canonical: dict[str, _T] = {}
    aliases: list[tuple[str, _T]] = []
    for key, value in values.items():
        if key in options_def:
            canonical[key] = value
        else:
            aliases.append((key, value))
    for key, value in aliases:
        name = canonical_option(key, options_def)
        if name is None:
            # Let the caller's validation layer report the unknown option.
            canonical[key] = value
        else:
            canonical.setdefault(name, value)
    return canonical
