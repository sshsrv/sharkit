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
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from sharkit.tools.base import ExecutionContext
from sharkit.tools.loader import default_tools_dir, load_tool

MAX_WORKERS = 4

# (tool path, option that receives the identifier[, fixed options])
PivotSpec = tuple[str, str] | tuple[str, str, dict[str, str]]

SOCIAL_PIVOTS: list[PivotSpec] = [
    ("osint/recon/usernames/keybase_lookup", "username"),
    ("osint/recon/usernames/github_lookup", "username"),
    ("osint/recon/usernames/mastodon_lookup", "acct"),
    ("osint/recon/usernames/bluesky_lookup", "actor"),
    ("osint/recon/usernames/telegram_profile", "username"),
    ("osint/recon/usernames/hackernews_lookup", "username"),
]
GAMING_PIVOTS: list[PivotSpec] = [
    ("osint/recon/gaming/roblox_lookup", "username"),
    ("osint/recon/gaming/steam_lookup", "account"),
]
ACCOUNT_PIVOTS: list[PivotSpec] = [
    ("osint/recon/usernames/username_check", "username"),
]
AGGREGATOR_PIVOTS: list[PivotSpec] = [
    ("osint/recon/usernames/sherlock", "username"),
    ("osint/recon/usernames/maigret", "username"),
    ("osint/recon/hybrid/blackbird", "query", {"type": "username"}),
    ("osint/recon/usernames/socialscan", "query"),
]

PRESETS: dict[str, list[PivotSpec]] = {
    "social": SOCIAL_PIVOTS,
    "gaming": GAMING_PIVOTS,
    "accounts": ACCOUNT_PIVOTS,
    "aggregators": AGGREGATOR_PIVOTS,
    "all": SOCIAL_PIVOTS + GAMING_PIVOTS + ACCOUNT_PIVOTS + AGGREGATOR_PIVOTS,
}


def _norm(spec: PivotSpec) -> tuple[str, str, dict[str, str]]:
    if len(spec) == 2:
        return (spec[0], spec[1], {})
    stem, option, options = spec
    return (stem, option, dict(options))


ALL_PIVOTS = {
    Path(spec[0]).name: _norm(spec) for spec in PRESETS["all"]
}

HIGH_SOURCES = {
    "github_lookup",
    "keybase_lookup",
    "mastodon_lookup",
    "bluesky_lookup",
    "telegram_profile",
    "hackernews_lookup",
    "roblox_lookup",
    "steam_lookup",
    "username_check",
}
MEDIUM_SOURCES = {
    "sherlock",
    "maigret",
    "blackbird",
    "socialscan",
    "social_analyzer",
}
CONFIDENCE_RANK = {"high": 2, "medium": 1, "weak": 0}


@dataclass(frozen=True)
class PivotRun:
    name: str
    success: bool
    text: str
    error: str
    options: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Signal:
    kind: str
    value: str
    source: str
    confidence: str = "high"


def selected_pivots(
    preset: str, explicit: str = ""
) -> list[tuple[str, str, dict[str, str]]]:
    """Resolve a preset and/or an explicit comma-separated tool list."""
    chosen: list[tuple[str, str, dict[str, str]]] = []
    seen: set[str] = set()
    if explicit:
        for token in explicit.split(","):
            name = token.strip()
            if not name or name in seen:
                continue
            pivot = ALL_PIVOTS.get(name)
            if pivot is not None:
                chosen.append(pivot)
                seen.add(name)
        if chosen:
            return chosen
    return [_norm(spec) for spec in PRESETS.get(preset, PRESETS["social"])]


def run_pivots(
    identifier: str,
    preset: str,
    explicit: str = "",
    config_dir: Path | None = None,
) -> list[PivotRun]:
    """Execute the selected pivots for one identifier, preserving order."""
    tools_dir = default_tools_dir()
    loaded: list[tuple[str, type, str, str, dict[str, str]]] = []
    for stem, option, options in selected_pivots(preset, explicit):
        found = load_tool(tools_dir, stem)
        if found is not None:
            tool_class, path = found
            loaded.append((Path(stem).name, tool_class, path, option, options))

    cfg = config_dir or (Path.home() / ".config" / "sharkit")

    def invoke(
        item: tuple[str, type, str, str, dict[str, str]],
    ) -> PivotRun:
        name, tool_class, path, option, fixed = item
        merged = {**fixed, option: identifier}
        context = ExecutionContext(
            tool_name=path,
            options=merged,
            config_dir=cfg,
        )
        try:
            result = tool_class().execute(context)
        except Exception as exc:
            return PivotRun(name, False, "", str(exc), options=fixed)
        if result.success:
            text = result.data.get("clean_result")
            if text is None:
                text = result.data.get("result", "")
            return PivotRun(name, True, str(text), "", options=fixed)
        return PivotRun(name, False, "", str(result.error or "no data"), options=fixed)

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
    "logo": "logo",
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

_GENERIC_URL_MARKERS = (
    "telegram.org/img/",
    "t_logo",
    "avatar_default",
    "default_avatar",
    "about:blank",
)
_GRAVATAR_DEFAULTS = {"identicon", "mp", "mm", "blank", "retro", "404", "default"}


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


def _is_generic_asset_url(raw_url: str, *, logo_label: bool = False) -> bool:
    raw = raw_url.strip()
    lowered = raw.lower()
    if lowered in {"about:blank", "about:blank#"}:
        return True
    for marker in _GENERIC_URL_MARKERS:
        if marker in lowered:
            return True

    parts = urlsplit(raw)
    host = parts.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    path = parts.path or ""
    query = parse_qs(parts.query)

    # Generic gravatar placeholders (do not drop real unique gravatar hashes
    # unless an explicit default/identicon marker is present).
    if host == "gravatar.com" and path.startswith("/avatar"):
        default = (query.get("d") or query.get("default") or [""])[0].lower()
        forced = (query.get("f") or [""])[0].lower()
        return default in _GRAVATAR_DEFAULTS or forced == "y"

    # GitHub avatars are unique per user; only drop obvious identicon hosts.
    if host == "identicons.github.com":
        return True

    # Logo labels pointing at a bare domain root are generic platform assets.
    return bool(
        logo_label and parts.scheme in ("http", "https") and host and path in ("", "/")
    )


def _is_quoted_handle_line(clean: str) -> bool:
    return clean.startswith(">") or "rt @" in clean.lower() or "via @" in clean.lower()


def _confidence_for_source(source: str) -> str:
    if source in MEDIUM_SOURCES:
        return "medium"
    if source in HIGH_SOURCES:
        return "high"
    # Unknown sources default to high for backward compatibility.
    return "high"


def extract_signals(
    text: str, source: str, confidence: str | None = None
) -> list[Signal]:
    """Turn a tool's report text into normalized, comparable identifiers."""
    found: list[Signal] = []
    seen: set[tuple[str, str]] = set()
    signal_confidence = confidence or _confidence_for_source(source)

    def add(
        kind: str,
        value: str,
        normalizer: Callable[[str], str] = _normalize,
    ) -> None:
        if not value:
            return
        normalized = normalizer(value)
        if not normalized or normalized in _PLACEHOLDERS:
            return
        key = (kind, normalized)
        if key in seen:
            return
        seen.add(key)
        found.append(Signal(kind, normalized, source, signal_confidence))

    def add_url(value: str, *, logo_label: bool = False) -> None:
        raw = value.strip().rstrip(".,;)")
        if not raw or _is_generic_asset_url(raw, logo_label=logo_label):
            return
        add("url", raw, _normalize_url)

    def add_avatar(value: str) -> None:
        raw = value.strip().rstrip(".,;)")
        if not raw or _is_generic_asset_url(raw):
            return
        add("avatar", raw, _normalize_url)

    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("Source:"):
            continue
        quoted = _is_quoted_handle_line(clean)
        label, separator, value = clean.partition(":")
        label = label.strip().lower()
        if separator and label not in _IGNORED_LABELS:
            if label in _PLATFORM_LABELS:
                first = value.strip().split(" (", 1)[0].strip().lstrip("@")
                if first and first.lower() not in _PLACEHOLDERS:
                    add("handle", f"{label.split()[0]}:{first}")
            kind = _LABEL_KINDS.get(label)
            if kind == "url":
                add_url(value)
            elif kind == "logo":
                add_url(value, logo_label=True)
            elif kind == "avatar":
                add_avatar(value)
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
                        add_url(sub_value.strip())
        for email in _EMAIL_RE.findall(clean):
            add("email", email)
        for address in _BTC_RE.findall(clean):
            add("crypto", address)
        if not quoted:
            for handle in _HANDLE_RE.findall(clean):
                add("handle", handle)
        if label not in _IGNORED_LABELS:
            for url in _URL_RE.findall(clean):
                if _is_generic_asset_url(url):
                    continue
                add("url", url, _normalize_url)
    return found


def collect_signals(runs: list[PivotRun]) -> list[Signal]:
    signals: list[Signal] = []
    for run in runs:
        if run.success and run.text:
            signals.extend(extract_signals(run.text, run.name))
    return signals


def dedupe_signals(signals: list[Signal]) -> list[Signal]:
    """Group by (kind, value) and keep the highest-confidence signal.

    When confidence ties, prefer a native (high) source over an aggregator one.
    """
    best: dict[tuple[str, str], Signal] = {}
    for signal in signals:
        key = (signal.kind, signal.value)
        current = best.get(key)
        if current is None:
            best[key] = signal
            continue
        cur_rank = CONFIDENCE_RANK.get(current.confidence, 0)
        new_rank = CONFIDENCE_RANK.get(signal.confidence, 0)
        if new_rank > cur_rank:
            best[key] = signal
            continue
        if new_rank == cur_rank:
            cur_native = current.source in HIGH_SOURCES
            new_native = signal.source in HIGH_SOURCES
            if new_native and not cur_native:
                best[key] = signal
    return list(best.values())
