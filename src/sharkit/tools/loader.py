from __future__ import annotations

import importlib.util
import inspect
import logging
import sys
from pathlib import Path

from sharkit.tools.base import Tool, ToolMetadata
from sharkit.tools.registry import ToolRegistry


def default_tools_dir() -> Path:
    """Directory that ships with sharkit and holds the bundled tools."""
    return Path(__file__).parent


def build_registry(tools_dir: Path | None = None) -> ToolRegistry:
    """Discover tools under ``tools_dir`` (defaults to the bundled dir)."""
    registry = ToolRegistry()
    for tool_class, tool_path in discover_tools(tools_dir or default_tools_dir()):
        registry.register_tool(tool_class, tool_path)
    return registry


def discover_tools(tools_dir: Path) -> list[tuple[type[Tool], str | None]]:
    tool_classes: list[tuple[type[Tool], str | None]] = []

    if not tools_dir.is_dir():
        return tool_classes

    for py_file in sorted(tools_dir.rglob("*.py")):
        if py_file.name.startswith("_"):
            continue

        loaded = _import_file(py_file)
        if loaded is None:
            continue

        relative_path = str(py_file.relative_to(tools_dir).with_suffix(""))
        for attr in _tool_classes(loaded):
            tool_classes.append((attr, relative_path))

    return tool_classes


def find_tool_file(tools_dir: Path, query: str) -> Path | None:
    """Locate the tool file matching ``query`` without importing anything.

    Matches the full relative path (``osint/recon/network/ip_info``) or the
    file name, ignoring case and the ``-``/``_`` distinction. Returns None
    when the filesystem cannot decide (no match, or several files sharing a
    name), so callers can fall back to full discovery.
    """
    if not tools_dir.is_dir():
        return None

    normalized = _normalize(query)
    by_name: list[Path] = []
    for py_file in tools_dir.rglob("*.py"):
        if py_file.name.startswith("_"):
            continue
        if query == str(py_file.relative_to(tools_dir).with_suffix("")):
            return py_file
        if _normalize(py_file.stem) == normalized:
            by_name.append(py_file)

    return by_name[0] if len(by_name) == 1 else None


def load_tool(tools_dir: Path, query: str) -> tuple[type[Tool], str] | None:
    """Fast path: import only the one tool file that matches ``query``.

    Avoids importing the whole tool set (the bulk of `sharkit run` start-up)
    when the user already named the tool. Returns None when the file cannot
    be located or does not expose a valid Tool subclass; the caller then
    falls back to ``build_registry``.
    """
    py_file = find_tool_file(tools_dir, query)
    if py_file is None:
        return None

    loaded = _import_file(py_file)
    if loaded is None:
        return None

    classes = _tool_classes(loaded)
    if not classes:
        return None
    return classes[0], str(py_file.relative_to(tools_dir).with_suffix(""))


def _normalize(value: str) -> str:
    return value.lower().replace("-", "_")


def _tool_classes(module: object) -> list[type[Tool]]:
    """Every valid Tool subclass exposed by a freshly imported tool module."""
    found: list[type[Tool]] = []
    for attr_name in dir(module):
        attr = getattr(module, attr_name)
        if (
            inspect.isclass(attr)
            and issubclass(attr, Tool)
            and attr is not Tool
            and _has_valid_metadata(attr)
        ):
            found.append(attr)
    return found


def _import_file(file_path: Path) -> object | None:
    tool_name = f"sharkit._dynamic.{file_path.stem}"

    # Reuse an already-imported copy of the same file: re-running the module
    # would create a second, distinct class object for one tool (the fast
    # path and full discovery must agree on identity).
    cached = sys.modules.get(tool_name)
    if cached is not None:
        cached_path = Path(getattr(cached, "__file__", "") or "")
        if cached_path.resolve() == file_path.resolve():
            return cached

    spec = importlib.util.spec_from_file_location(tool_name, file_path)
    if spec is None or spec.loader is None:
        return None

    try:
        tool = importlib.util.module_from_spec(spec)
        sys.modules[tool_name] = tool
        spec.loader.exec_module(tool)
        return tool
    except Exception as exc:
        logging.getLogger(__name__).warning(
            "Failed to load tool %s: %s", file_path, exc
        )
        sys.modules.pop(tool_name, None)
        return None


def _has_valid_metadata(cls: type[Tool]) -> bool:
    metadata = getattr(cls, "metadata", None)
    return isinstance(metadata, ToolMetadata)
