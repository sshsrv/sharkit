from __future__ import annotations

import re
import shutil
import textwrap
import unicodedata

from sharkit.output.theme import (
    BOLD,
    DIM,
    GRAY,
    PINK,
    RESET,
    WHITE,
    hex_to_ansi,
)

ANSI_RE = re.compile(r"\033\[[0-9;]*m")

BANNER_ART = r'''   .x+=:.                                              ..         .         s
  z`    ^%    .uef^"                             < .z@8"`        @88>      :8
     .   <k :d88E                      .u    .    !@88E          %8P      .88
   .@8Ned8" `888E             u      .d88B :@8c   '888E   u       .      :888ooo
 .@^%8888"   888E .z8k     us888u.  ="8888f8888r   888E u@8NL   .@88u  -*8888888
x88:  `)8b.  888E~?888L .@88 "8888"   4888>'88"    888E`"88*"  ''888E`   8888
8888N=*8888  888E  888E 9888  9888    4888> '      888E .dN.     888E    8888
 %8"    R88  888E  888E 9888  9888    4888>        888E~8888     888E    8888
  @8Wou 9%   888E  888E 9888  9888   .d888L .+     888E '888&    888E   .8888Lu=
.888888P`    888E  888E 9888  9888   ^"8888*"      888E  9888.   888&   ^%888*
`   ^"F     m888N= 888> "888*""888"     "Y"      '"888*" 4888"   R888"    'Y"
             `Y"   888   ^Y"   ^Y'                  ""    ""      ""
                  J88"
                  @%
                :"'''


def _visible_len(text: str) -> int:
    clean = ANSI_RE.sub("", text)
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in clean)


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _visible_len(text))


def truncate_text(text: str, width: int) -> str:
    """Cut a cell to ``width`` visible columns, appending an ellipsis.

    ANSI escapes are dropped from the truncated text so a colored cell can
    never leave a half-written escape sequence behind.
    """
    if width <= 0:
        return ""
    clean = ANSI_RE.sub("", text)
    if _visible_len(clean) <= width:
        return text
    if width == 1:
        return "…"
    target = width - 1
    kept: list[str] = []
    used = 0
    for ch in clean:
        char_width = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if used + char_width > target:
            break
        kept.append(ch)
        used += char_width
    return "".join(kept).rstrip() + "…"


def _fit_widths(widths: list[int], budget: int) -> list[int]:
    """Shrink the widest/rightmost columns first until the table fits."""
    fitted = list(widths)
    total = sum(fitted) + 2 * max(0, len(fitted) - 1)
    if total <= budget:
        return fitted

    excess = total - budget
    # Keep a readable minimum per column before touching the left columns.
    minimums = [max(4, min(width, 12)) for width in fitted]
    for i in reversed(range(len(fitted))):
        take = min(excess, max(0, fitted[i] - minimums[i]))
        fitted[i] -= take
        excess -= take
        if excess == 0:
            return fitted

    # Very narrow terminal: even the minimums do not fit.
    for i in reversed(range(len(fitted))):
        take = min(excess, max(0, fitted[i] - 1))
        fitted[i] -= take
        excess -= take
        if excess == 0:
            break
    return fitted


def _center(text: str, width: int) -> str:
    vis = _visible_len(text)
    if vis >= width:
        return text
    total = width - vis
    left = total // 2
    return " " * left + text + " " * (total - left)


def _term_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns


class Renderer:
    def panel(
        self,
        title: str | None,
        content: str,
        min_width: int = 0,
        centered: bool = False,
        wrap: bool = False,
        wrap_width: int = 72,
    ) -> None:
        if wrap:
            width = max(20, min(wrap_width, _term_width() - 4))
            wrapped: list[str] = []
            for para in content.splitlines():
                if para.strip() == "":
                    wrapped.append("")
                else:
                    wrapped.extend(textwrap.wrap(para, width) or [""])
            lines = wrapped
        else:
            lines = content.splitlines()
        content_width = max((_visible_len(line) for line in lines), default=0)
        title_width = _visible_len(title) if title else 0
        inner = max(content_width, title_width + 3, min_width)

        if title is None:
            top = f"{PINK}╭{'─' * (inner + 2)}╮{RESET}"
        elif centered:
            gap = inner - title_width
            left = gap // 2
            right = gap - left
            top = (
                f"{PINK}╭{'─' * left}{RESET} {BOLD}{WHITE}{title}{RESET}"
                f"{PINK} {'─' * right}╮{RESET}"
            )
        else:
            dashes = max(0, inner - title_width - 1)
            top = f"{PINK}╭─ {BOLD}{WHITE}{title}{RESET}{PINK} {'─' * dashes}╮{RESET}"

        if centered:
            body = [f"{PINK}│{RESET} {_center(line, inner)} {PINK}│{RESET}" for line in lines]
        else:
            body = [f"{PINK}│{RESET} {_pad(line, inner)} {PINK}│{RESET}" for line in lines]
        bottom = f"{PINK}╰{'─' * (inner + 2)}╯{RESET}"

        all_lines = [top, *body, bottom]
        if centered:
            pad = max(0, (_term_width() - (inner + 4)) // 2)
            all_lines = [" " * pad + ln for ln in all_lines]
        for ln in all_lines:
            print(ln)

    def info(self, message: str) -> None:
        print(f"{WHITE}{message}{RESET}")

    def success(self, message: str) -> None:
        self.panel("success", message)

    def warning(self, message: str) -> None:
        self.panel("warning", message)

    def error(self, message: str) -> None:
        self.panel("error", message)

    def banner(
        self,
        tool_count: int = 0,
        centered: bool = True,
        message: str | None = None,
    ) -> None:
        # Imported here: resolving the version costs ~90ms of
        # importlib.metadata that non-banner code paths never need.
        from sharkit import __version__

        if centered:
            self._print_centered_block(BANNER_ART)
            print()
            print(
                self._centered_line(
                    f"{BOLD}{PINK}sharkit{RESET} {DIM}v{__version__}{RESET}"
                    f"{WHITE} • the intelligence framework :3{RESET}"
                )
            )
        else:
            for ln in BANNER_ART.splitlines():
                print(f"{PINK}{ln}{RESET}")
            print()
            print(
                f"{BOLD}{PINK}sharkit{RESET} {DIM}v{__version__}{RESET}"
                f"{WHITE} • the intelligence framework :3{RESET}"
            )
        print()

        if message is not None:
            self.centered_box(message)
            return

        print(self._centered_line(f"{DIM}currently serving {tool_count} tools{RESET}"))
        print()
        disclaimer = (
            "sharkit is intended for lawful OSINT research, authorized security testing, "
            "education, and legitimate investigations. You are responsible for complying "
            "with applicable laws, permissions, and terms of service.\n\n"
            "sharkit does not guarantee anonymity."
        )
        self.panel("disclaimer", disclaimer, centered=True, wrap=True, wrap_width=72)

    def centered_box(self, content: str) -> None:
        self.panel(None, content, centered=True)

    def _print_centered_block(self, text: str, color: str = PINK) -> None:
        lines = text.splitlines()
        max_w = max((_visible_len(ln) for ln in lines), default=0)
        pad = max(0, (_term_width() - max_w) // 2)
        for ln in lines:
            print(f"{color}{' ' * pad}{ln}{RESET}")

    def _centered_line(self, text: str) -> str:
        pad = max(0, (_term_width() - _visible_len(text)) // 2)
        return " " * pad + text

    def table(
        self,
        title: str,
        headers: list[str],
        rows: list[list[str]],
        centered: bool = False,
        max_width: int | None = None,
    ) -> None:
        col_count = len(headers)
        col_widths = [0] * col_count
        for i, h in enumerate(headers):
            col_widths[i] = _visible_len(h)
        for row in rows:
            for i in range(col_count):
                cell = row[i] if i < len(row) else ""
                col_widths[i] = max(col_widths[i], _visible_len(cell))

        # Box borders ('│ ' and ' │') consume four columns.
        budget = max_width if max_width is not None else max(24, _term_width() - 4)
        col_widths = _fit_widths(col_widths, budget)

        def fmt_row(cells: list[str]) -> str:
            parts = []
            for i in range(col_count):
                cell = cells[i] if i < len(cells) else ""
                parts.append(_pad(truncate_text(cell, col_widths[i]), col_widths[i]))
            return "  ".join(parts)

        content_lines = [fmt_row(headers)] + [fmt_row(r) for r in rows]
        content_width = max((_visible_len(line) for line in content_lines), default=0)
        body_width = content_width + 2
        title_width = _visible_len(title)
        box_width = body_width + 2

        if centered:
            gap = body_width - title_width
            left = gap // 2
            right = gap - left
            top = (
                f"{PINK}╭{'─' * left}{RESET} {BOLD}{WHITE}{title}{RESET}"
                f"{PINK} {'─' * right}╮{RESET}"
            )
        else:
            dashes = max(0, body_width - title_width - 3)
            top = f"{PINK}╭─ {BOLD}{WHITE}{title}{RESET}{PINK} {'─' * dashes}╮{RESET}"
        header_cells = [f"{BOLD}{WHITE}{h}{RESET}" for h in headers]
        header_line = f"{PINK}│{RESET} {fmt_row(header_cells)} {PINK}│{RESET}"
        sep = f"{PINK}├{'─' * body_width}┤{RESET}"
        if centered:
            row_lines = [
                f"{PINK}│{RESET} {_center(fmt_row(row), content_width)} {PINK}│{RESET}"
                for row in rows
            ]
        else:
            row_lines = [f"{PINK}│{RESET} {fmt_row(row)} {PINK}│{RESET}" for row in rows]
        bottom = f"{PINK}╰{'─' * body_width}╯{RESET}"

        all_lines = [top, header_line, sep, *row_lines, bottom]
        if centered:
            pad = max(0, (_term_width() - box_width) // 2)
            all_lines = [" " * pad + ln for ln in all_lines]
        for ln in all_lines:
            print(ln)

    def tool_output(
        self,
        data: dict[str, object],
        tool_name: str = "output",
        tool_color: str = GRAY,
    ) -> None:
        """Render tool output: dash for single-line, gutter for multi-line."""
        text = data.get("result") or data.get("output") or ""
        if not text:
            return
        lines = str(text).splitlines()
        c = hex_to_ansi(tool_color) if tool_color.startswith("#") else tool_color
        if len(lines) == 1:
            print(f"{c}{BOLD}{tool_name} - {RESET}{lines[0]}")
        else:
            for i, line in enumerate(lines):
                self.gutter(tool_name, line, tool_color, i == 0)

    def raw(self, text: str) -> None:
        print(text, end="")

    def log_line(self, tag: str, message: str, color: str = PINK) -> None:
        lines = message.splitlines() or [""]
        self.gutter(tag, lines[0], color, is_first=True)
        for line in lines[1:]:
            print(f"{color}{BOLD}│{RESET} {line}")

    def dash_line(self, tag: str, message: str) -> None:
        """Render tag - message (single-line dash format without │)."""
        print(f"{PINK}{BOLD}{tag} - {RESET}{message}")

    def gutter(self, name: str, line: str, color: str, is_first: bool) -> None:
        c = hex_to_ansi(color) if color.startswith("#") else color
        if is_first:
            prefix = f"{RESET}{c}{BOLD}{name}{RESET} {c}{BOLD}│{RESET} "
        else:
            prefix = f"{RESET}{' ' * (_visible_len(name) + 1)}{c}{BOLD}│{RESET} "
        print(prefix + line)

    def support_creator(
        self, author: str, tool_name: str, git_url: str | None = None
    ) -> None:
        repo = (git_url or "").strip().rstrip("/")
        if "/releases/" in repo:
            repo = repo.split("/releases/", 1)[0]
        if repo.endswith(".git"):
            repo = repo[:-4]
        lines = [
            f"Thanks to {author} for building {tool_name}!",
            "If you find this tool useful, please consider:",
            "",
        ]
        if repo:
            lines.extend(
                [
                    f"⭐ Star the repo: {repo}",
                    f"🐛 Report issues: {repo}/issues",
                    f"💰 Sponsor the author: {repo}/sponsors",
                ]
            )
        else:
            lines.append(
                f"{DIM}Find {tool_name} on PyPI or GitHub and support its author!{RESET}"
            )
        lines.extend(
            [
                "",
                f"{DIM}Without creators like them, sharkit wouldn't exist! :3{RESET}",
            ]
        )
        self.panel(None, "\n".join(lines))
