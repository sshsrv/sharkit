"""Offline tests for the file-backed rate-limit coordinator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sharkit.tools import _ratelimit
from sharkit.tools._ratelimit import Limiter, backoff_delay, is_rate_limit


@pytest.fixture()
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    durations: list[float] = []
    monkeypatch.setattr(_ratelimit.time, "sleep", durations.append)
    return durations


def test_note_error_sets_a_cooldown_that_clear_resets(tmp_path: Path) -> None:
    limiter = Limiter(tmp_path, "svc", min_interval=0, cooldown=120)

    assert limiter.cooldown_remaining() == 0
    limiter.note_error(seconds=5)
    assert limiter.cooldown_remaining() > 0

    limiter.note_error(seconds=120, now=1000)
    assert limiter.cooldown_remaining(now=1000) == 120
    assert limiter.cooldown_remaining(now=1010) == 110

    limiter.clear()
    assert limiter.cooldown_remaining(now=1000) == 0


def test_wait_with_zero_interval_does_not_sleep_and_persists_state(
    tmp_path: Path, sleeps: list[float]
) -> None:
    limiter = Limiter(tmp_path, "svc", min_interval=0, cooldown=1)

    assert limiter.wait() == 0.0
    assert sleeps == []

    path = tmp_path / "rate_limits.json"
    assert path.is_file()
    payload = json.loads(path.read_text(encoding="utf-8"))
    last_call = payload["svc"]["last_call"]
    assert isinstance(last_call, (int, float))
    assert last_call > 0
    assert "cooldown_until" not in payload["svc"]

    other = Limiter(tmp_path, "svc", min_interval=0)
    assert other._entry()["last_call"] == last_call


def test_wait_sleeps_out_an_active_cooldown_without_real_delay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sleeps: list[float]
) -> None:
    monkeypatch.setattr(_ratelimit.time, "time", lambda: 1000.0)
    limiter = Limiter(tmp_path, "svc", min_interval=0, cooldown=30)
    limiter.note_error(seconds=30)

    assert limiter.cooldown_remaining() == 30
    assert limiter.wait() == pytest.approx(30)
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(30)
    assert "cooldown_until" not in limiter._entry()


def test_services_share_one_valid_json_state_file_without_interfering(
    tmp_path: Path,
) -> None:
    first = Limiter(tmp_path, "svc-a", min_interval=0)
    second = Limiter(tmp_path, "svc-b", min_interval=0)

    first.wait()
    second.note_error(seconds=60)

    payload = json.loads((tmp_path / "rate_limits.json").read_text(encoding="utf-8"))
    assert set(payload) == {"svc-a", "svc-b"}
    assert "cooldown_until" not in payload["svc-a"]
    assert payload["svc-b"]["errors"] == 1

    assert Limiter(tmp_path, "svc-a").cooldown_remaining() == 0
    assert Limiter(tmp_path, "svc-b").cooldown_remaining() > 0

    second.clear()
    assert Limiter(tmp_path, "svc-b").cooldown_remaining() == 0
    assert "svc-a" in json.loads((tmp_path / "rate_limits.json").read_text())


def test_backoff_delay_grows_and_caps() -> None:
    assert backoff_delay(0) == 1.0
    assert backoff_delay(1) == 2.0
    assert backoff_delay(2) == 4.0
    assert backoff_delay(10) == 60.0
    assert backoff_delay(3, base=3.0, cap=10.0) == 10.0


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("HTTP 429", True),
        ("429 Too Many Requests", True),
        ("rate limit exceeded", True),
        ("Retry-After: 30", True),
        ("please slow down", True),
        ("no breaches found", False),
        ("200 OK", False),
        ("", False),
    ],
)
def test_is_rate_limit_recognises_common_phrasings(message: str, expected: bool) -> None:
    assert is_rate_limit(message) is expected
