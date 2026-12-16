from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from sharkit.exceptions import ToolError


@dataclass(frozen=True)
class OptionDefinition:
    name: str
    description: str
    required: bool = False
    default: str | None = None
    value: str | None = None
    type: str = "str"
    choices: list[str] | None = None


_TRUE_VALUES = ("yes", "true", "enabled", "1", "on")
_FALSE_VALUES = ("no", "false", "disabled", "0", "off")


def parse_bool(value: str | bool | None) -> bool:
    """Parse a boolean option value.

    Unset options (``None`` or an empty/blank string) are treated as ``False``
    so a missing value can never crash a tool that reads a bool flag. Accepts
    the usual yes/no, true/false, 1/0 and on/off spellings.
    """
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    normalized = value.strip().lower()
    if not normalized or normalized in _FALSE_VALUES:
        return False
    if normalized in _TRUE_VALUES:
        return True
    raise ValueError(
        f"Cannot parse {value!r} as boolean (expected: yes/no/true/false/1/0)"
    )


def validate_options(
    options: dict[str, str],
    options_def: dict[str, OptionDefinition],
    *,
    format_name: Callable[[str], str] = str,
) -> list[str]:
    """Validate option values against their definitions.

    Returns a list of human-readable errors (empty when everything is valid).
    Checks for missing required options, unknown option names, values outside
    a declared ``choices`` set, and unparsable booleans. Shared by the one-shot
    CLI and the MCP server so both enforce the same rules; ``format_name``
    renders an option name for the caller's audience (e.g. "--flag").
    """
    errors: list[str] = []

    for name, opt in options_def.items():
        value = options.get(name)
        if opt.required and opt.default is None and (value is None or not value.strip()):
            errors.append(f"missing required option: {format_name(name)}")

    for name, value in options.items():
        definition = options_def.get(name)
        if definition is None:
            errors.append(f"unknown option: {format_name(name)}")
            continue
        flag = format_name(name)
        if definition.choices and value not in definition.choices:
            choices = ", ".join(definition.choices)
            errors.append(f"{flag}: {value!r} is not valid (choices: {choices})")
        if definition.type == "bool":
            try:
                parse_bool(value)
            except ValueError:
                errors.append(f"{flag}: {value!r} is not a boolean (use true/false)")

    return errors


@dataclass(frozen=True)
class ToolInstallSpec:
    """Curated install recipe for one external tool.

    ``git_url``/``requirements_file``/``pip_args`` cover the common case of a
    cloned repo plus a venv. Two extra cases exist because several upstream
    projects publish a squatted or stub package on PyPI:

    * ``pip_install_repo`` installs the cloned checkout itself (``pip install
      <repo>``), which is the only trustworthy source for those projects.
    * ``release_url``/``release_bin`` fetch a prebuilt upstream release
      archive and unpack its binary into ``<tool>/bin`` — no compiler or
      language toolchain needed. The URL may contain ``{os}`` and ``{arch}``
      placeholders (e.g. ``..._Linux_{arch}.tar.gz``).
    """

    git_url: str | None
    requirements_file: str | None = None
    pip_args: list[str] = field(default_factory=list)
    entry: str | None = None
    venv: bool = True
    pip_install_repo: bool = False
    release_url: str | None = None
    release_bin: str | None = None
    # Pin the checkout to a tag/branch/commit and verify release archives by
    # digest. Neither is set for legacy specs, which keeps updates working.
    ref: str | None = None
    sha256: str | None = None


@dataclass(frozen=True)
class ToolMetadata:
    name: str
    description: str
    category: str
    author: str
    version: str
    options: dict[str, OptionDefinition] = field(default_factory=dict)
    safety: str = "safe"
    install: ToolInstallSpec | None = None
    color: str | None = None
    examples: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ExecutionContext:
    tool_name: str
    options: dict[str, str]
    config_dir: Path
    renderer: Any | None = None


@dataclass(frozen=True)
class Result:
    success: bool
    data: dict[str, object] = field(default_factory=dict)
    error: str | None = None


class Tool(ABC):
    metadata: ToolMetadata

    def get_metadata(self) -> ToolMetadata:
        return self.metadata

    @abstractmethod
    def get_options(self) -> dict[str, OptionDefinition]: ...

    def set_option(self, key: str, value: str | None) -> None:
        """Set (or clear, with ``None``) one option value."""
        options = self.get_options()
        opt = options.get(key)
        if opt is None:
            raise ToolError(f'Option "{key}" not found.')
        if opt.type == "bool" and value is not None:
            # Persist the canonical spelling, reject garbage here instead of
            # letting it crash later inside execute().
            if not value.strip():
                value = "false"
            else:
                try:
                    value = "true" if parse_bool(value) else "false"
                except ValueError as exc:
                    raise ToolError(str(exc)) from exc
        elif value is not None and opt.choices and value not in opt.choices:
            raise ToolError(
                f'Value "{value}" is not in choices: {", ".join(opt.choices)}'
            )
        options[key] = replace(opt, value=value)

    @abstractmethod
    def execute(self, context: ExecutionContext) -> Result: ...
