from __future__ import annotations

import difflib
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import TextIO

from sharkit.config.paths import get_config_dir
from sharkit.output.renderer import Renderer, _term_width, truncate_text
from sharkit.tools._aliases import canonical_option, canonicalize_options
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    validate_options,
)
from sharkit.tools.loader import build_registry, default_tools_dir, load_tool
from sharkit.tools.registry import ToolRegistry

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

# Keys in Result.data that are rendered as the tool's main output (or are
# implementation details) rather than as extra "key: value" lines.
_OUTPUT_KEYS = ("result", "output", "clean_result", "findings", "exit_code", "aborted")

_GENERAL_USAGE = """\
Usage: sharkit run <tool> [options] [--json]

Run a single tool once and exit, without starting the interactive framework.

Options:
  --json          Emit the result as machine-readable JSON on stdout.
  --clean         Render the noise-filtered result when the tool provides one.
  -h, --help      Show this help.

Examples:
  sharkit run ip_info --ip 1.1.1.1
  sharkit run dns_lookup --domain example.com --type A
  sharkit run sherlock --username alice --json

Notes:
  Tools are referenced by their short name (ip_info), full path
  (osint/recon/network/ip_info) or any unique substring.
  Pass "sharkit run <tool> --help" for per-tool options.

Shell completion:
  eval "$(sharkit run --completions bash)"   # bash
  eval "$(sharkit run --completions zsh)"    # zsh
  sharkit run --completions fish | source     # fish
"""

COMPLETION_SHELLS = ("bash", "zsh", "fish")

# Modules that live next to the tools but are framework internals, not tools.
# They are skipped by the filesystem-only tool completion.
_CORE_TOOL_MODULES = {"base", "loader", "manager", "registry"}

_BASH_COMPLETION = """\
# bash completion for sharkit
_sharkit_complete() {
    COMPREPLY=()
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local i run_idx=-1
    for ((i = 1; i < COMP_CWORD; i++)); do
        if [[ "${COMP_WORDS[i]}" == "run" ]]; then
            run_idx=$i
            break
        fi
    done

    if [[ $run_idx -eq -1 ]]; then
        # Top level: subcommands and global flags.
        local candidates
        if [[ "$cur" == -* ]]; then
            candidates="--help --version -h -v"
        else
            candidates="run mcp"
        fi
        local word
        while IFS= read -r word; do
            COMPREPLY+=("$word")
        done < <(compgen -W "$candidates" -- "$cur")
        return
    fi

    local tool="${COMP_WORDS[run_idx + 1]}"

    if [[ "$tool" == "--completions" ]]; then
        local shell
        while IFS= read -r shell; do
            COMPREPLY+=("$shell")
        done < <(compgen -W "bash zsh fish" -- "$cur")
        return
    fi

    if [[ $COMP_CWORD -eq $((run_idx + 1)) ]]; then
        # The tool name itself (or run-level flags).
        if [[ "$cur" == -* ]]; then
            local flag
            while IFS= read -r flag; do
                COMPREPLY+=("$flag")
            done < <(compgen -W "--completions --help -h" -- "$cur")
        else
            local name
            while IFS= read -r name; do
                COMPREPLY+=("$name")
            done < <(sharkit run --complete "$cur" 2>/dev/null)
        fi
        return
    fi

    # Options (and option values) of the selected tool.
    local typed=()
    for ((i = run_idx + 2; i < COMP_CWORD; i++)); do
        typed+=("${COMP_WORDS[i]}")
    done
    local option
    while IFS= read -r option; do
        [[ -n "$option" ]] && COMPREPLY+=("$option")
    done < <(sharkit run --complete-options "$tool" "$cur" "${typed[@]}" 2>/dev/null)
}
complete -F _sharkit_complete sharkit
"""

_ZSH_COMPLETION = """\
#compdef sharkit
# zsh completion for sharkit
_sharkit_complete() {
    local cur="${words[CURRENT]}"
    local i run_idx=0
    for ((i = 2; i < CURRENT; i++)); do
        if [[ "${words[i]}" == "run" ]]; then
            run_idx=$i
            break
        fi
    done

    if (( run_idx == 0 )); then
        # Top level: subcommands and global flags.
        if [[ "$cur" == -* ]]; then
            compadd -- --help --version -h -v
        else
            compadd -- run mcp
        fi
        return
    fi

    local tool="${words[run_idx + 1]}"

    if [[ "$tool" == "--completions" ]]; then
        compadd -- bash zsh fish
        return
    fi

    if (( CURRENT == run_idx + 1 )); then
        # The tool name itself (or run-level flags).
        if [[ "$cur" == -* ]]; then
            compadd -- --completions --help -h
        else
            local -a tools
            tools=(${(f)"$(sharkit run --complete "$cur" 2>/dev/null)"})
            (( ${#tools} )) && compadd -- "${tools[@]}"
        fi
        return
    fi

    # Options (and option values) of the selected tool.
    local -a typed opts
    typed=(${words[run_idx + 2, CURRENT - 1]})
    opts=(${(f)"$(sharkit run --complete-options "$tool" "$cur" "${typed[@]}" 2>/dev/null)"})
    (( ${#opts} )) && compadd -- "${opts[@]}"
    return 0
}
# Registered explicitly: this script is eval'd, so the leading "#compdef"
# comment is inert (it only matters when the file sits in $fpath).
compdef _sharkit_complete sharkit
"""

_FISH_COMPLETION = """\
# fish completion for sharkit
# Install with: sharkit run --completions fish | source

function __sharkit_first_token
    test (count (commandline -opc)) -eq 1
end

function __sharkit_at_tool
    # "sharkit run <TAB>": pick the tool to run.
    set -l words (commandline -opc)
    test (count $words) -eq 2
    and test $words[2] = run
end

function __sharkit_after_tool
    # "sharkit run <tool> ... <TAB>": the tool's options.
    set -l words (commandline -opc)
    test (count $words) -ge 3
    and test $words[2] = run
    and test $words[3] != --completions
end

function __sharkit_at_shell
    # "sharkit run --completions <TAB>": the supported shells.
    set -l words (commandline -opc)
    test (count $words) -eq 3
    and test $words[3] = --completions
end

function __sharkit_tool_names
    sharkit run --complete (commandline -ct) 2>/dev/null
end

function __sharkit_option_names
    set -l words (commandline -opc)
    set -l prefix (commandline -ct)
    # An empty token yields no argument at all in fish, which would shift the
    # remaining ones: force exactly one (possibly empty) string.
    test (count $prefix) -gt 0
    or set prefix ''
    set -l typed
    if test (count $words) -gt 3
        set typed $words[4..-1]
    end
    sharkit run --complete-options $words[3] $prefix $typed 2>/dev/null
end

# Top level: subcommands and global flags.
complete -c sharkit -f -n '__sharkit_first_token' -a 'run' -d 'Run a tool once and exit'
complete -c sharkit -f -n '__sharkit_first_token' -a 'mcp' -d 'Serve tools over MCP on stdio'
complete -c sharkit -f -n '__sharkit_first_token' -a '--help' -d 'Show help'
complete -c sharkit -f -n '__sharkit_first_token' -a '--version' -d 'Show version'

# "sharkit run <TAB>": tool names, plus run-level flags.
complete -c sharkit -f -n '__sharkit_at_tool' -a '(__sharkit_tool_names)'
complete -c sharkit -f -n '__sharkit_at_tool' -a '--completions --help -h'

# "sharkit run --completions <TAB>": the supported shells.
complete -c sharkit -f -n '__sharkit_at_shell' -a 'bash zsh fish'

# "sharkit run <tool> <TAB>": the tool's options and their values.
complete -c sharkit -f -n '__sharkit_after_tool' -a '(__sharkit_option_names)'
"""


def _resolve_tool(
    registry: ToolRegistry, query: str
) -> tuple[type[Tool], str] | None:
    """Resolve a user-supplied query to (tool_class, canonical_path).

    Accepts the short name, the full path, a dash/underscore-insensitive
    variant, or a unique substring (mirroring the REPL's "use" behaviour).
    """
    for candidate in (query, query.replace("-", "_")):
        tool_class = registry.get_tool(candidate)
        if tool_class is not None:
            path = registry.get_tool_path(tool_class.metadata.name)
            return tool_class, path

    matches = registry.find_tools(query.lower().replace("-", "_"))
    if len(matches) == 1:
        path, _ = matches[0]
        tool_class = registry.get_tool(path)
        if tool_class is not None:
            return tool_class, path
    return None


def _known_names(registry: ToolRegistry) -> list[str]:
    names: set[str] = set()
    for path, tool_class in registry.get_all_tools().items():
        names.add(path)
        names.add(tool_class.metadata.name)
        names.add(path.split("/")[-1])
    return sorted(names)


def _completion_names_from_dir(tools_dir: Path) -> list[str]:
    """Tool names straight from the filesystem: no imports, instant on TAB.

    A tool file that turns out to be broken is still offered here; selecting
    it falls back to full discovery and reports the real error.
    """
    if not tools_dir.is_dir():
        return []
    return sorted(
        {
            p.stem
            for p in tools_dir.rglob("*.py")
            if not p.name.startswith("_") and p.stem not in _CORE_TOOL_MODULES
        }
    )


def _suggest(registry: ToolRegistry, query: str) -> str | None:
    close = difflib.get_close_matches(query, _known_names(registry), n=1, cutoff=0.6)
    if close:
        return close[0]
    # Fall back to a substring hint for partial input.
    matches = registry.find_tools(query.lower())
    if matches:
        return matches[0][0]
    return None


def _print_tool_list(registry: ToolRegistry, stream: TextIO) -> None:
    all_tools = registry.get_all_tools()
    print(f"\nAvailable tools ({len(all_tools)}):", file=stream)
    term = _term_width()
    path_width = max((len(p) for p in all_tools), default=0)
    # On narrow terminals leave at least half the line for the description.
    path_width = max(1, min(path_width, term // 2))
    desc_width = max(1, term - path_width - 4)
    for path in sorted(all_tools):
        description = all_tools[path].metadata.description
        print(
            f"  {truncate_text(path, path_width):<{path_width}}  "
            f"{truncate_text(description, desc_width)}",
            file=stream,
        )


def _print_general_usage(registry: ToolRegistry | None, stream: TextIO) -> None:
    print(_GENERAL_USAGE, file=stream)
    if registry is not None:
        _print_tool_list(registry, stream)


def _format_option_flag(name: str, opt: OptionDefinition) -> str:
    flag = f"--{name.replace('_', '-')}"
    if opt.type != "bool":
        flag += " <value>"
    return flag


def _print_tool_help(tool_class: type[Tool], path: str, stream: TextIO) -> None:
    metadata = tool_class.metadata
    options = tool_class().get_options()

    print(f"Usage: sharkit run {path} [options] [--json]", file=stream)
    print(file=stream)
    print(metadata.description, file=stream)
    if metadata.examples:
        print("\nExamples:", file=stream)
        width = max(1, _term_width() - 4)
        for example in metadata.examples:
            print(f"  {truncate_text(example, width)}", file=stream)
    print(f"Category: {metadata.category}", file=stream)
    if metadata.safety != "safe":
        print(f"Safety:   {metadata.safety}", file=stream)

    if options:
        print("\nOptions:", file=stream)
        width = max(len(_format_option_flag(n, o)) for n, o in options.items())
        for name, opt in options.items():
            flag = _format_option_flag(name, opt)
            details: list[str] = []
            if opt.required:
                details.append("required")
            if opt.choices:
                details.append("choices: " + ", ".join(opt.choices))
            if opt.type == "bool":
                details.append("true/false")
            if opt.default is not None:
                details.append(f"default: {opt.default}")
            suffix = f"  ({'; '.join(details)})" if details else ""
            desc_width = max(1, _term_width() - width - 4)
            print(
                f"  {flag:<{width}}  "
                f"{truncate_text(opt.description + suffix, desc_width)}",
                file=stream,
            )
        if any(o.type == "bool" for o in options.values()):
            print(
                "\n  Note: a bool flag without a value means true; "
                "use --<flag>=false to disable.",
                file=stream,
            )
    else:
        print("\nThis tool takes no options.", file=stream)

    print("\nGlobal flags:", file=stream)
    print("  --json      Machine-readable JSON output", file=stream)
    print("  --clean     Render the noise-filtered result, when available", file=stream)
    print("  -h, --help  Show this help", file=stream)
    if "json" in options:
        print(
            "\n  This tool has its own 'json' option: use --json=true to set it "
            "(bare --json is reserved for machine output).",
            file=stream,
        )


def _parse_args(
    args: list[str], options_def: dict[str, OptionDefinition]
) -> tuple[dict[str, str], bool, str | None]:
    """Parse one-shot tool arguments.

    Returns ``(options, help_requested, error)``. Understands ``--opt value``,
    ``--opt=value`` and bare ``--opt`` (true for bool options). The bare
    ``--json`` flag is reserved for machine-readable output and is not passed
    to the tool (use ``--json=<value>`` for a tool's native "json" option).
    """
    raw: dict[str, str] = {}
    help_requested = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-h", "--help"):
            help_requested = True
            i += 1
            continue
        if arg == "--json":
            # Reserved: consumed by the CLI, never forwarded to the tool.
            i += 1
            continue
        if not arg.startswith("--"):
            return raw, help_requested, f"Unexpected argument: {arg}"

        body = arg[2:]
        if "=" in body:
            key, _, value = body.partition("=")
            name = key.replace("-", "_")
            if canonical_option(name, options_def) is None:
                return raw, help_requested, f"Unknown option: --{key}"
            raw[name] = value
            i += 1
            continue

        name = body.replace("-", "_")
        canonical = canonical_option(name, options_def)
        if canonical is None or canonical not in options_def:
            return raw, help_requested, f"Unknown option: --{body}"
        if options_def[canonical].type == "bool":
            raw[name] = "true"
            i += 1
            continue
        if i + 1 < len(args) and not args[i + 1].startswith("--"):
            raw[name] = args[i + 1]
            i += 2
            continue
        return raw, help_requested, f"Option --{body} requires a value."

    return dict(canonicalize_options(raw, options_def)), help_requested, None


def _flag(name: str) -> str:
    """Render an option name the way the user typed it (``max_depth`` -> ``--max-depth``)."""
    return f"--{name.replace('_', '-')}"


def _emit_json(payload: dict[str, object]) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _fail_usage(message: str, json_mode: bool, tool: str | None = None) -> int:
    if json_mode:
        _emit_json({"tool": tool, "success": False, "data": {}, "error": message})
    else:
        print(f"error: {message}", file=sys.stderr)
    return EXIT_USAGE


def _execute(
    tool_class: type[Tool],
    path: str,
    options: dict[str, str],
    json_mode: bool,
    clean_mode: bool = False,
) -> int:
    tool = tool_class()
    metadata = tool.metadata
    short_name = path.split("/")[-1]
    tool_color = metadata.color or "#888888"

    config_dir = get_config_dir()
    config_dir.mkdir(parents=True, exist_ok=True)

    context = ExecutionContext(
        tool_name=metadata.name,
        options=options,
        config_dir=config_dir,
        renderer=None,
    )

    try:
        result = tool.execute(context)
    except KeyboardInterrupt:
        if json_mode:
            _emit_json(
                {"tool": path, "success": False, "data": {}, "error": "Aborted (Ctrl+C)."}
            )
        else:
            print("aborted (Ctrl+C).", file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - surface any tool crash cleanly
        if json_mode:
            _emit_json(
                {"tool": path, "success": False, "data": {}, "error": str(exc)}
            )
        else:
            print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILURE

    if clean_mode and isinstance(result.data.get("clean_result"), str):
        # Keep the original payload intact; only the render/JSON view changes.
        result = replace(
            result, data={**result.data, "result": result.data["clean_result"]}
        )

    if json_mode:
        _emit_json(
            {
                "tool": path,
                "success": result.success,
                "data": result.data,
                "error": result.error,
            }
        )
    else:
        _render_text(result, short_name, tool_color)

    return EXIT_OK if result.success else EXIT_FAILURE


def _render_text(result: Result, short_name: str, tool_color: str) -> None:
    if not result.success:
        if result.error:
            print(f"error: {result.error}", file=sys.stderr)
        return

    if not result.data:
        return

    renderer = Renderer()
    if "result" in result.data or "output" in result.data:
        renderer.tool_output(result.data, short_name, tool_color)

    extras = {k: v for k, v in result.data.items() if k not in _OUTPUT_KEYS}
    for key, value in extras.items():
        print(f"{key}: {value}")


def _handle_completions(shell: str) -> int:
    scripts = {"bash": _BASH_COMPLETION, "zsh": _ZSH_COMPLETION, "fish": _FISH_COMPLETION}
    script = scripts.get(shell)
    if script is None:
        supported = " or ".join(COMPLETION_SHELLS)
        print(
            f"error: --completions requires a shell ({supported}); "
            'e.g. eval "$(sharkit run --completions bash)"',
            file=sys.stderr,
        )
        return EXIT_USAGE
    print(script, end="")
    return EXIT_OK


def _option_name(word: str) -> str | None:
    """``--type`` -> ``type``; None when the word is not a bare option flag."""
    if not word.startswith("--") or "=" in word:
        return None
    return word[2:].replace("-", "_")


def _complete_options(args: list[str], tools_dir: Path) -> int:
    """Hidden helper: option flags and values for one tool.

    Usage: ``sharkit run --complete-options <tool> <current> [<typed>...]``

    ``<current>`` is the token being typed; ``<typed>`` are the option words
    already on the line. Answers the shell completion scripts (bash, zsh,
    fish). Never prints errors: completion must stay silent on failure.
    """
    if not args:
        return EXIT_OK

    tool_query = args[0]
    current = args[1] if len(args) > 1 else ""
    typed = args[2:]

    fast = load_tool(tools_dir, tool_query)
    if fast is not None:
        tool_class = fast[0]
    else:
        registry = build_registry(tools_dir)
        resolved = _resolve_tool(registry, tool_query)
        if resolved is None:
            return EXIT_OK
        tool_class = resolved[0]

    options = tool_class().get_options()

    # Completing the value of an option ("--type <TAB>").
    if not current.startswith("--"):
        name = _option_name(typed[-1]) if typed else None
        if name is not None and name in options:
            opt = options[name]
            # Only declared choices get suggestions: bools are set with a bare
            # flag (``--pdf``) and free-form values would just be noise.
            if opt.choices:
                for choice in opt.choices:
                    if choice.startswith(current):
                        print(choice)
            return EXIT_OK

    # Completing "--flag" or "--flag=value".
    if "=" in current:
        head, _, partial = current.partition("=")
        name = _option_name(head)
        eq_opt = options.get(name) if name else None
        if eq_opt is None:
            return EXIT_OK
        values = list(eq_opt.choices) if eq_opt.choices else []
        if eq_opt.type == "bool":
            values = ["true", "false"]
        for value in values:
            if value.startswith(partial):
                print(f"{head}={value}")
        return EXIT_OK

    flags = {_flag(name) for name in options}
    flags.update({"--json", "-h", "--help"})
    # Flags already typed are not offered again ("--mode slow <TAB>").
    used = {
        word.partition("=")[0] for word in typed if word.startswith("-") and len(word) > 1
    }
    for flag in sorted(flags - used):
        if flag.startswith(current):
            print(flag)
    return EXIT_OK


def run(args: list[str], tools_dir: Path | None = None) -> int:
    """Entry point for ``sharkit run``. Returns the process exit code."""
    json_mode = "--json" in args
    clean_mode = "--clean" in args
    args = [arg for arg in args if arg != "--clean"]
    tools_dir = tools_dir or default_tools_dir()

    if args and args[0] in ("-h", "--help"):
        _print_general_usage(build_registry(tools_dir), sys.stdout)
        return EXIT_OK

    if args and args[0] == "--completions":
        shell = args[1] if len(args) > 1 else ""
        return _handle_completions(shell)

    if args and args[0] == "--complete":
        # Hidden helper used by the generated shell completion scripts.
        # Served from the filesystem so TAB stays instant.
        prefix = args[1] if len(args) > 1 else ""
        for name in _completion_names_from_dir(tools_dir):
            if name.startswith(prefix):
                print(name)
        return EXIT_OK

    if args and args[0] == "--complete-options":
        # Hidden helper: options/choices of one tool for the shell scripts.
        return _complete_options(args[1:], tools_dir)

    if not args:
        _print_general_usage(build_registry(tools_dir), sys.stdout)
        return EXIT_USAGE

    tool_query, rest = args[0], args[1:]

    # Fast path: locate and import only the named tool. Full discovery (and
    # its substring matching / suggestions) kicks in only when this misses.
    fast = load_tool(tools_dir, tool_query)
    if fast is not None:
        tool_class, path = fast
    else:
        registry = build_registry(tools_dir)
        resolved = _resolve_tool(registry, tool_query)
        if resolved is None:
            suggestion = _suggest(registry, tool_query)
            message = f"unknown tool: {tool_query}"
            if suggestion:
                message += f" (did you mean: {suggestion}?)"
            return _fail_usage(message, json_mode)
        tool_class, path = resolved

    options_def = tool_class().get_options()
    options, help_requested, parse_error = _parse_args(rest, options_def)

    if help_requested:
        _print_tool_help(tool_class, path, sys.stdout)
        return EXIT_OK
    if parse_error is not None:
        return _fail_usage(parse_error, json_mode, tool=path)

    # Blank values mean "not set" (e.g. --json= or --flag ""): drop them so
    # required checks see a missing value and declared defaults still apply.
    options = {name: value for name, value in options.items() if value.strip()}

    validation_errors = validate_options(options, options_def, format_name=_flag)
    if validation_errors:
        return _fail_usage("; ".join(validation_errors), json_mode, tool=path)

    # Apply declared defaults for options the user did not provide, matching
    # what the interactive RunCommand injects.
    for name, opt in options_def.items():
        if name not in options and opt.default is not None:
            options[name] = opt.default

    return _execute(tool_class, path, options, json_mode, clean_mode)
