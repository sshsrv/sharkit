"""Small shared rate-limit coordinator for keyless OSINT APIs.

State lives in ``<config_dir>/rate_limits.json`` so separate processes (CLI,
MCP server, concurrent pivots) share the same cooldowns. Tools call
``Limiter.wait()`` before a request and ``note_error()`` when an API says
"slow down". No dependency beyond the standard library.
"""
from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_MIN_INTERVAL = 1.0
DEFAULT_COOLDOWN = 60.0
_STATE_FILE = "rate_limits.json"


def _load(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _save(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".ratelimit-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
        os.replace(tmp_name, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)


class Limiter:
    """A per-service, file-backed cooldown/interval limiter."""

    def __init__(
        self,
        config_dir: Path,
        service: str,
        *,
        min_interval: float = DEFAULT_MIN_INTERVAL,
        cooldown: float = DEFAULT_COOLDOWN,
    ) -> None:
        self.path = Path(config_dir) / _STATE_FILE
        self.service = service
        self.min_interval = max(0.0, min_interval)
        self.cooldown = max(0.0, cooldown)
        self._lock = threading.Lock()

    def _entry(self) -> dict[str, float]:
        entry = _load(self.path).get(self.service, {})
        return entry if isinstance(entry, dict) else {}

    def _write_entry(self, entry: dict[str, float]) -> None:
        state = _load(self.path)
        state[self.service] = entry
        _save(self.path, state)

    def cooldown_remaining(self, now: float | None = None) -> float:
        """Seconds left in an active cooldown (0 when the service is usable)."""
        until = float(self._entry().get("cooldown_until", 0.0))
        return max(0.0, until - (time.time() if now is None else now))

    def wait(self) -> float:
        """Block until the service is usable; return seconds actually slept."""
        with self._lock:
            now = time.time()
            entry = self._entry()
            slept = 0.0
            until = float(entry.get("cooldown_until", 0.0))
            if until > now:
                slept = until - now
                time.sleep(slept)
                now = time.time()
            last = float(entry.get("last_call", 0.0))
            gap = self.min_interval - (now - last)
            if gap > 0:
                time.sleep(gap)
                slept += gap
                now += gap
            entry["last_call"] = now
            entry.pop("cooldown_until", None)
            self._write_entry(entry)
            return slept

    def note_error(self, seconds: float | None = None, now: float | None = None) -> None:
        """Put the service in cooldown after a 429/503/rate-limit response."""
        delay = self.cooldown if seconds is None else max(0.0, seconds)
        with self._lock:
            entry = self._entry()
            entry["cooldown_until"] = (time.time() if now is None else now) + delay
            entry["errors"] = int(entry.get("errors", 0)) + 1
            self._write_entry(entry)

    def clear(self) -> None:
        """Forget state for this service (tests / manual reset)."""
        with self._lock:
            state = _load(self.path)
            state.pop(self.service, None)
            _save(self.path, state)


def backoff_delay(attempt: int, base: float = 2.0, cap: float = 60.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base ** max(0, attempt))


def is_rate_limit(message: str) -> bool:
    """Recognise the usual rate-limit phrasings from public APIs."""
    lowered = message.lower()
    return any(
        marker in lowered
        for marker in ("429", "rate limit", "too many requests", "retry-after", "slow down")
    )
