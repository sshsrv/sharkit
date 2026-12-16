from __future__ import annotations

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

ACTIONS = ("install", "list", "status", "update", "uninstall", "verify")


def _external_catalog() -> dict[str, ToolMetadata]:
    """Closed catalog of installable external tools, keyed by name and path.

    Built from the ``ToolInstallSpec`` each bundled tool declares in its
    metadata: nothing outside this catalog can be installed, so an agent
    calling this tool can never turn it into arbitrary shell execution.
    """
    from sharkit.tools.loader import build_registry

    catalog: dict[str, ToolMetadata] = {}
    for key, tool_class in build_registry().get_all_tools().items():
        metadata = tool_class.metadata
        if metadata.install is None:
            continue
        catalog.setdefault(metadata.name, metadata)
        if "/" in key:
            catalog.setdefault(key, metadata)
    return catalog


class ToolInstallTool(Tool):
    metadata = ToolMetadata(
        name="tool_install",
        description=(
            "Install or manage external tools"
        ),
        category="system",
        author="sharkit",
        version="0.1.0",
        safety="moderate",
        color="#F39C12",
        examples=[
            "sharkit run tool_install --action list",
            "sharkit run tool_install --action install --name sherlock",
        ],
        tags=["install", "external", "setup", "verify"],
    )

    def __init__(self) -> None:
        catalog = _external_catalog()
        # ``_resolve`` accepts both the short name and the full path, so the
        # declared choices must contain both spellings too; otherwise CLI/MCP
        # validation rejects a path that execute() would happily resolve.
        choices = sorted(catalog)
        self._catalog = catalog
        self._options: dict[str, OptionDefinition] = {
            "action": OptionDefinition(
                name="action",
                description=(
                    "What to do: install (default), list, status, update, "
                    "uninstall or verify"
                ),
                required=False,
                default="install",
                choices=list(ACTIONS),
            ),
            "name": OptionDefinition(
                name="name",
                description=(
                    "Tool name from action=list (not needed for list)"
                ),
                required=False,
                choices=choices or None,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def _resolve(self, name: str) -> ToolMetadata | None:
        """Look a catalog entry up by tool name or full path (exact, then
        case-insensitive), so callers may pass either form."""
        if name in self._catalog:
            return self._catalog[name]
        lowered = name.lower()
        for key, metadata in self._catalog.items():
            if key.lower() == lowered:
                return metadata
        return None

    def execute(self, context: ExecutionContext) -> Result:
        from sharkit.tools.manager import ToolManager

        action = (context.options.get("action") or "install").strip().lower()
        if action not in ACTIONS:
            choices = ", ".join(ACTIONS)
            return Result(
                success=False,
                error=f"Invalid action '{action}'. Choose from: {choices}",
            )

        if action == "list":
            return self._list_tools()

        name = (context.options.get("name") or "").strip()
        if not name:
            return Result(
                success=False,
                error=f"Option 'name' is required for action '{action}'.",
            )

        metadata = self._resolve(name)
        if metadata is None or metadata.install is None:
            available = ", ".join(sorted({m.name for m in self._catalog.values()}))
            return Result(
                success=False,
                error=(
                    f'"{name}" is not an installable external tool. '
                    f"Closed catalog: {available}"
                ),
            )

        spec = metadata.install
        manager = ToolManager()
        tool_name = metadata.name

        if action == "status":
            installed = manager.is_installed(tool_name)
            state = "installed" if installed else "not installed"
            lines = [
                f'Tool "{tool_name}": {state}',
                f"  Category:   {metadata.category}",
                f"  Install at: {manager.install_path(tool_name)}",
                f"  Upstream:   {spec.git_url or 'pip only'}",
            ]
            return Result(
                success=True,
                data={
                    "result": "\n".join(lines),
                    "name": tool_name,
                    "installed": installed,
                },
            )

        if action == "verify":
            ok, message = manager.verify(tool_name, spec)
            return Result(
                success=ok,
                data={
                    "result": message,
                    "name": tool_name,
                    "action": action,
                    "installed": manager.is_installed(tool_name),
                    "verified": ok,
                },
                error=None if ok else message,
            )

        if action == "install" and manager.is_installed(tool_name):
            return Result(
                success=True,
                data={
                    "result": (
                        f'Tool "{tool_name}" is already installed. '
                        "Use action=update to refresh it."
                    ),
                    "name": tool_name,
                    "action": action,
                    "installed": True,
                },
            )

        progress: list[str] = []
        first = [True]
        renderer = context.renderer
        tag = f"install {tool_name}"
        color = self.metadata.color or "#888888"

        def on_progress(message: str) -> None:
            progress.append(message)
            if renderer is not None:
                renderer.gutter(tag, message, color, is_first=first[0])
                first[0] = False

        if action == "install":
            ok, message = manager.install(tool_name, spec, on_progress=on_progress)
        elif action == "update":
            ok, message = manager.update(tool_name, spec, on_progress=on_progress)
        else:
            ok, message = manager.uninstall(tool_name)

        installed = manager.is_installed(tool_name)
        lines = [message]
        if progress:
            lines.append("Progress:")
            lines.extend(f"  - {step}" for step in progress)
        if ok and action == "install":
            lines.append(f'Next: call the "{tool_name}" tool to use it.')

        data: dict[str, object] = {
            "result": "\n".join(lines),
            "name": tool_name,
            "action": action,
            "installed": installed,
        }
        if progress:
            data["progress"] = progress
        if ok:
            return Result(success=True, data=data)
        return Result(success=False, data=data, error=message)

    def _list_tools(self) -> Result:
        from sharkit.tools.manager import ToolManager

        manager = ToolManager()
        unique = {meta.name: meta for meta in self._catalog.values()}
        installed_count = sum(
            1 for name in unique if manager.is_installed(name)
        )
        lines = [
            f"Installable external tools: {len(unique)} "
            f"({installed_count} installed)"
        ]
        for name in sorted(unique):
            meta = unique[name]
            state = "installed" if manager.is_installed(name) else "missing"
            lines.append(f"  {name:<20} {state:<10} {meta.category}")
        lines.append("")
        lines.append(
            "Install one with: tool_install (action=install, name=<name>)"
        )
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "count": len(unique),
                "installed_count": installed_count,
            },
        )
