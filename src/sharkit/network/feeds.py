from __future__ import annotations

import time
from pathlib import Path

from sharkit.config import get_cache_dir
from sharkit.network.client import HttpClient

DEFAULT_TTL_HOURS: float = 24.0
MAX_FEED_BYTES: int = 20 * 1024 * 1024


class FeedError(RuntimeError):
    """A public feed could not be downloaded and no cached copy exists."""


def fetch_feed(
    url: str,
    filename: str,
    *,
    ttl_hours: float = DEFAULT_TTL_HOURS,
    timeout: float = 60.0,
) -> bytes:
    """Return a public feed's bytes, cached under the user cache directory.

    The file is re-downloaded when it is missing or older than
    ``ttl_hours``. If the download fails but a (possibly stale) cached copy
    exists, that copy is served instead so the tools keep working with the
    data they already have.
    """
    path = get_cache_dir() / filename
    try:
        if path.exists() and time.time() - path.stat().st_mtime < ttl_hours * 3600:
            return path.read_bytes()
    except OSError:
        pass

    try:
        with HttpClient() as client:
            resp = client.get(url, timeout=timeout, strict=False)
        if resp.status_code != 200:
            raise FeedError(f"HTTP {resp.status_code} for {url}")
        content = resp.content[:MAX_FEED_BYTES]
        _write_atomic(path, content)
        return content
    except Exception as exc:
        stale = _read_if_exists(path)
        if stale is not None:
            return stale
        if isinstance(exc, FeedError):
            raise
        raise FeedError(f"cannot fetch {filename}: {exc}") from exc


def feed_age_hours(filename: str) -> float | None:
    """Age of a cached feed in hours, or None when it is not cached."""
    path = get_cache_dir() / filename
    try:
        return (time.time() - path.stat().st_mtime) / 3600.0
    except OSError:
        return None


def _read_if_exists(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _write_atomic(path: Path, content: bytes) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(content)
        tmp.replace(path)
    except OSError:
        pass  # cache is best-effort; the bytes are returned anyway
