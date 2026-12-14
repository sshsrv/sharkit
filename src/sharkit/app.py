from __future__ import annotations

import sys
from collections.abc import Callable

from sharkit import cli, mcp

NON_LINUX_MESSAGE = (
    "sharkit is a shark.\n"
    "it was built for open water,\n"
    "where it can actually swim.\n"
    "\n"
    "windows is more of a glass aquarium.\n"
    "tidy, bright, and a little too enclosed.\n"
    "\n"
    "the shark doesn't dislike the aquarium.\n"
    "it just wasn't shaped for it,\n"
    "and it shows.\n"
    "\n"
    "find us in linux.\n"
    "mrrp :3"
)

# Top-level subcommands handled without starting the interactive REPL.
# Anything else falls through to the REPL.
_SUBCOMMANDS: dict[str, Callable[[list[str]], int]] = {
    "run": cli.run,
    "mcp": mcp.serve,
}

# Global flags handled before anything touches the terminal. They must never
# clear the screen or open the REPL (README documents them as one-shot).
_GLOBAL_FLAGS = ("-h", "--help", "-v", "--version")

_USAGE = """\
Usage: sharkit <command> [options]

Commands:
  run <tool> [options]   Run a tool once and exit (see: sharkit run --help)
  mcp                    Serve sharkit's tools over MCP on stdio
  --help, -h             Show this help
  --version, -v          Show the version

With no command, sharkit starts the interactive shell.

Shell completion:
  eval "$(sharkit run --completions bash)"   # bash
  eval "$(sharkit run --completions zsh)"    # zsh
  sharkit run --completions fish | source     # fish
"""


def _print_version() -> int:
    # Imported lazily: reading the installed version costs ~80ms of
    # importlib.metadata scanning that one-shot runs never need.
    from sharkit import __version__

    print(f"sharkit {__version__}")
    return 0


def _print_usage() -> int:
    print(_USAGE, end="")
    return 0


def _start_repl() -> int:
    """Run the interactive shell.

    The REPL stack (prompt_toolkit alone is ~190ms) is imported here rather
    than at module level so ``sharkit run`` / ``sharkit mcp`` stay fast.
    """
    from sharkit.commands.builtins import BUILTIN_COMMANDS
    from sharkit.commands.registry import CommandRegistry
    from sharkit.config.manager import ConfigManager
    from sharkit.console.repl import Console
    from sharkit.exceptions import SharkitError
    from sharkit.history.manager import HistoryManager
    from sharkit.output.renderer import Renderer
    from sharkit.tools.loader import build_registry
    from sharkit.tools.manager import ToolManager

    renderer = Renderer()
    config_manager = ConfigManager()
    history_manager = HistoryManager()

    tool_registry = build_registry()
    tool_manager = ToolManager()

    command_registry = CommandRegistry()
    for command_class in BUILTIN_COMMANDS:
        command_registry.register_command(command_class)

    renderer.banner(tool_count=len(tool_registry.list_tools()))
    print()

    console = Console(
        command_registry=command_registry,
        tool_registry=tool_registry,
        tool_manager=tool_manager,
        config_manager=config_manager,
        history_manager=history_manager,
        renderer=renderer,
    )

    try:
        console.run()
    except KeyboardInterrupt:
        print()
    except SharkitError as exc:
        renderer.error(str(exc))
        return 1

    return 0


def main() -> int:
    argv = sys.argv[1:]

    if argv and argv[0] in _GLOBAL_FLAGS:
        # Handled before the terminal is touched: no clear-screen, no REPL.
        return _print_version() if argv[0] in ("-v", "--version") else _print_usage()

    if sys.platform == "win32":
        # sharkit only swims in open water: refuse before doing any work.
        from sharkit.output.renderer import Renderer

        Renderer().banner(tool_count=0, message=NON_LINUX_MESSAGE)
        return 1

    subcommand = _SUBCOMMANDS.get(argv[0]) if argv else None
    if subcommand is not None:
        # Subcommands own the terminal: never clear the screen for them.
        return subcommand(argv[1:])

    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[3J\033[H")
        sys.stdout.flush()

    return _start_repl()
