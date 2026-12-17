"""Shared plumbing for the profile aggregation and correlation tools.

Tools are loaded through the normal loader (no duplicate parsing logic) and
run in a small thread pool so a six-source report does not take six sequential
timeouts. Signal extraction works on the human-readable ``data.result`` that
every bundled tool produces, which keeps existing tools untouched.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from sharkit.tools.base import ExecutionContext
from sharkit.tools.loader import default_tools_dir, load_tool

MAX_WORKERS = 4

# (tool path, option that receives the identifier)
SOCIAL_PIVOTS: list[tuple[str, str]] = [
    ("osint/recon/usernames/keybase_lookup", "username"),
    ("osint/recon/usernames/github_lookup", "username"),
    ("osint/recon/usernames/mastodon_lookup", "acct"),
    ("osint/recon/usernames/bluesky_lookup", "actor"),
    ("osint/recon/usernames/telegram_profile", "username"),
    ("osint/recon/usernames/hackernews_lookup", "username"),
]
GAMING_PIVOTS: list[tuple[str, str]] = [
    ("osint/recon/gaming/roblox_lookup", "username"),
    ("osint/recon/gaming/steam_lookup", "account"),
]
ACCOUNT_PIVOTS: list[tuple[str, str]] = [
    ("osint/recon/usernames/username_check", "username"),
]

PRESETS: dict[str, list[tuple[str, str]]] = {
    "social": SOCIAL_PIVOTS,
    "gaming": GAMING_PIVOTS,
    "accounts": ACCOUNT_PIVOTS,
    "all": SOCIAL_PIVOTS + GAMING_PIVOTS + ACCOUNT_PIVOTS,
}
ALL_PIVOTS = {Path(stem).name: (stem, option) for stem, option in PRESETS["all"]}


@dataclass(frozen=True)
class PivotRun:
    name: str
    success: bool
    text: str
    error: str


@dataclass(frozen=True)
class Signal:
    kind: str
    value: str
    source: str


def selected_pivots(preset: str, explicit: str = "") -> list[tuple[str, str]]:
    """Resolve a preset and/or an explicit comma-separated tool list."""
    chosen: list[tuple[str, str]] = []
    if explicit:
        for token in explicit.split(","):
            name = token.strip()
            if not name:
                continue
            pivot = ALL_PIVOTS.get(name)
            if pivot is not None and pivot not in chosen:
                chosen.append(pivot)
        if chosen:
            return chosen
    return list(PRESETS.get(preset, PRESETS["social"]))


def run_pivots(
    identifier: str,
    preset: str,
    explicit: str = "",
    config_dir: Path | None = None,
) -> list[PivotRun]:
    """Execute the selected pivots for one identifier, preserving order."""
    tools_dir = default_tools_dir()
    loaded: list[tuple[str, type, str, str]] = []
    for stem, option in selected_pivots(preset, explicit):
        found = load_tool(tools_dir, stem)
        if found is not None:
            tool_class, path = found
            loaded.append((Path(stem).name, tool_class, path, option))

    cfg = config_dir or (Path.home() / ".config" / "sharkit")

    def invoke(item: tuple[str, type, str, str]) -> PivotRun:
        name, tool_class, path, option = item
        context = ExecutionContext(
            tool_name=path,
            options={option: identifier},
            config_dir=cfg,
        )
        try:
            result = tool_class().execute(context)
        except Exception as exc:
            return PivotRun(name, False, "", str(exc))
        if result.success:
            return PivotRun(name, True, str(result.data.get("result", "")), "")
        return PivotRun(name, False, "", str(result.error or "no data"))

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = [pool.submit(invoke, item) for item in loaded]
        return [future.result() for future in futures]


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_BTC_RE = re.compile(r"\b(?:1|3)[1-9A-HJ-NP-Za-km-z]{25,34}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"'|]+")
_HANDLE_RE = re.compile(r"(?<![\w/])@([A-Za-z0-9_]{3,32})")

_LABEL_KINDS: dict[str, str] = {
    "full name": "name",
    "name": "name",
    "display name": "name",
    "email": "email",
    "location": "location",
    "pgp fingerprint": "pgp",
    "did": "did",
    "twitter/x": "twitter",
    "twitter": "twitter",
    "github": "github",
    "reddit": "reddit",
    "hackernews": "hackernews",
    "telegram": "telegram",
    "blog": "url",
    "profile": "url",
    "url": "url",
    "avatar": "avatar",
    "image": "avatar",
}
_PLACEHOLDERS = {"-", "?", "n/a", "none", "null", "unknown", "not available"}

_IGNORED_LABELS = {
    "source",
    "item urls",
    "recent item ids",
    "joined",
    "created",
    "updated",
    "followers",
    "following",
    "posts",
    "public repos",
    "gists",
    "karma",
    "submissions",
    "members",
    "online",
    "verification level",
    "channel",
    "bot",
    "locked",
    "bio",
    "company",
    "description",
    "about",
    "features",
    "expires",
    "server",
    "vanity url",
    "icon",
    "source(s)",
}
_PLATFORM_LABELS = {
    "keybase user",
    "github user",
    "mastodon account",
    "bluesky profile",
    "telegram profile",
    "hacker news user",
    "roblox user",
    "steam profile",
    "discord user",
}


def _normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().strip(".,;").lower())


def _normalize_url(value: str) -> str:
    raw = value.strip().rstrip(".,;)")
    parts = urlsplit(raw)
    if parts.scheme in ("http", "https") and parts.netloc:
        host = parts.netloc.lower()
        if host.startswith("www."):
            host = host[4:]
        path = parts.path.rstrip("/")
        return f"{host}{path}"
    return _normalize(raw)


def extract_signals(text: str, source: str) -> list[Signal]:
    """Turn a tool's report text into normalized, comparable identifiers."""
    found: list[Signal] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str, normalizer: Callable[[str], str] = _normalize) -> None:
        if not value:
            return
        normalized = normalizer(value)
        if not normalized or normalized in _PLACEHOLDERS:
            return
        key = (kind, normalized)
        if key in seen:
            return
        seen.add(key)
        found.append(Signal(kind, normalized, source))

    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("Source:"):
            continue
        label, separator, value = clean.partition(":")
        label = label.strip().lower()
        if separator and label not in _IGNORED_LABELS:
            if label in _PLATFORM_LABELS:
                first = value.strip().split(" (", 1)[0].strip().lstrip("@")
                if first and first.lower() not in _PLACEHOLDERS:
                    add("handle", f"{label.split()[0]}:{first}")
            kind = _LABEL_KINDS.get(label)
            if kind == "url":
                add("url", value, _normalize_url)
            elif kind == "avatar":
                add("avatar", value, _normalize_url)
            elif kind in ("name", "email", "location", "pgp", "did"):
                add(kind, value)
            elif kind in ("github", "twitter", "reddit", "hackernews", "telegram"):
                raw = value.strip()
                if raw and raw.lower() not in _PLACEHOLDERS:
                    add("handle", f"{kind}:{raw}")
            elif label == "fields":
                for part in value.split("|"):
                    _, sub_sep, sub_value = part.partition(":")
                    if sub_sep and sub_value.strip():
                        add("url", sub_value.strip(), _normalize_url)
        for email in _EMAIL_RE.findall(clean):
            add("email", email)
        for address in _BTC_RE.findall(clean):
            add("crypto", address)
        for handle in _HANDLE_RE.findall(clean):
            add("handle", handle)
        if label not in _IGNORED_LABELS:
            for url in _URL_RE.findall(clean):
                add("url", url, _normalize_url)
    return found


def collect_signals(runs: list[PivotRun]) -> list[Signal]:
    signals: list[Signal] = []
    for run in runs:
        if run.success and run.text:
            signals.extend(extract_signals(run.text, run.name))
    return signals
