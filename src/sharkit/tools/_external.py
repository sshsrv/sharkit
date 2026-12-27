from __future__ import annotations

import contextlib
import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import sys
import termios
from pathlib import Path
from typing import Any

from sharkit.output.theme import PINK, hex_to_ansi
from sharkit.tools._output import add_clean_result
from sharkit.tools.base import Result

_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", re.DOTALL)


def _clean_ansi(text: str) -> str:
    text = _OSC_RE.sub("", text)
    return _CSI_RE.sub(lambda m: m.group(0) if m.group(0).endswith("m") else "", text)


def _strip_ansi(text: str) -> str:
    """Remove every escape sequence (used when capturing, not streaming)."""
    text = _OSC_RE.sub("", text)
    return _CSI_RE.sub("", text)


def missing_tool_error(name: str) -> str:
    """Uniform error for an external tool that has not been installed yet.

    Points the caller at the ``tool_install`` tool (MCP clients can call it
    to install on demand) and at the REPL ``install`` command, so the same
    wording works from every surface.
    """
    return (
        f'Tool "{name}" is not installed. '
        f'Install it with the tool_install tool (action=install, name="{name}"), '
        f"or run: install {name}"
    )


def run_external_tool(
    *,
    name: str,
    color: str | None,
    cmd: list[str],
    cwd: Path,
    renderer: Any,
    wide: bool = False,
    capture: bool | None = None,
) -> Result:
    """Run an external CLI tool attached to a pty and stream its output.

    Sets up a pseudo-terminal so the child tool emits colored output, then
    relays lines through the renderer's gutter. Handles Ctrl+C by terminating
    the child and returning a success Result with empty data. Any launch
    failure returns a failure Result.

    Output handling:
      * ``capture=True``  -> collect cleaned output into
        ``Result.data["result"]`` with ``data["exit_code"]``; ``success``
        reflects the child exit code (used by one-shot / ``--json`` runs).
      * ``capture=False`` -> stream to the renderer (REPL behaviour).
      * ``capture=None``  -> auto: capture when there is no renderer to stream
        to or when stdout is not a terminal, else stream. This lets the CLI
        opt into capture (renderer=None for JSON, non-TTY pipes) without each
        tool having to plumb a flag through.
    """
    if capture is None:
        capture = renderer is None or not sys.stdout.isatty()

    tool_color = hex_to_ansi(color) if color else PINK

    master, slave = pty.openpty()
    try:
        winsize = struct.pack("HHHH", 1000, 10000, 0, 0)
        fcntl.ioctl(master, termios.TIOCSWINSZ, winsize)
        attrs = termios.tcgetattr(master)
        attrs[1] &= ~termios.OPOST
        termios.tcsetattr(master, termios.TCSANOW, attrs)
    except OSError:
        pass

    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["FORCE_COLOR"] = "1"
    env["CLICOLOR"] = "1"
    env["CLICOLOR_FORCE"] = "1"
    if wide:
        env["COLUMNS"] = "10000"

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=slave,
            stderr=slave,
            stdin=subprocess.DEVNULL,
            cwd=str(cwd),
            env=env,
            start_new_session=True,
        )
    except Exception as e:
        with contextlib.suppress(OSError):
            os.close(master)
        return Result(success=False, error=f"Failed to run {name}: {e}")
    finally:
        with contextlib.suppress(OSError):
            os.close(slave)

    first = True
    current = ""
    started = False
    pending_blank = False
    aborted = False
    captured: list[str] = []

    def emit(raw: str, is_first: bool) -> None:
        # Captured output is destined for data/JSON: strip every escape.
        # Streamed output goes to a terminal: keep colour (drop the rest).
        text = _strip_ansi(raw) if capture else _clean_ansi(raw)
        if capture:
            captured.append(text)
        elif renderer is not None:
            renderer.gutter(name, text, tool_color, is_first)
        else:
            print(text)

    try:
        while True:
            try:
                r, _, _ = select.select([master], [], [], 0.5)
            except (OSError, ValueError):
                break
            if not r:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            if not started:
                chunk = chunk.lstrip(b"\n")
                started = True
            for ch in chunk.decode("utf-8", errors="replace"):
                if ch == "\n":
                    if current:
                        if pending_blank:
                            emit("", False)
                            pending_blank = False
                        emit(current, first)
                        first = False
                        current = ""
                    else:
                        pending_blank = True
                    current = ""
                elif ch == "\r":
                    current = ""
                else:
                    current += ch
    except KeyboardInterrupt:
        aborted = True
        with contextlib.suppress(OSError):
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.kill()
        current = ""
    finally:
        if current:
            emit(current, first)
        with contextlib.suppress(OSError):
            os.close(master)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.kill()
            proc.wait(timeout=2)

    exit_code = proc.returncode if proc.returncode is not None else -1

    if aborted:
        if capture:
            return Result(
                success=False,
                data=add_clean_result(
                    {
                        "result": "\n".join(captured),
                        "exit_code": exit_code,
                        "aborted": True,
                    }
                ),
                error="Run aborted (Ctrl+C).",
            )
        # Streaming path: keep historic REPL behaviour (silent success).
        if renderer is not None:
            print("\r\033[K", end="")
            renderer.gutter(name, "Run aborted (Ctrl+C).", tool_color, first)
        else:
            print("Run aborted (Ctrl+C).")
        return Result(success=True, data={})

    if capture:
        data: dict[str, object] = add_clean_result(
            {
                "result": "\n".join(captured),
                "exit_code": exit_code,
            }
        )
        if exit_code == 0:
            return Result(success=True, data=data)
        return Result(
            success=False,
            data=data,
            error=f"{name} exited with code {exit_code}",
        )

    return Result(success=True, data={})
