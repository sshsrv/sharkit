from __future__ import annotations

from sharkit.tools._external import missing_tool_error, run_external_tool
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolInstallSpec,
    ToolMetadata,
)


class PyahmiaTool(Tool):
    metadata = ToolMetadata(
        name="pyahmia",
        description="Search the Ahmia dark web index",
        category="osint.recon.darkweb",
        author="sharkit",
        version="0.1.0",
        safety="moderate",
        color="#9B59B6",
        install=ToolInstallSpec(git_url=None, pip_args=["pyahmia"]),
        examples=["sharkit run pyahmia --query example"],
        tags=["darkweb", "onion", "tor", "ahmia"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Search query for Ahmia dark web search engine",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        from sharkit.tools.manager import ToolManager

        name = self.metadata.name
        manager = ToolManager()
        if not manager.is_installed(name):
            return Result(
                success=False,
                error=missing_tool_error(name),
            )

        query = context.options.get("query") or ""
        if not query:
            return Result(success=False, error="Option 'query' is required.")

        install_dir = manager.install_path(name)
        venv_bin = install_dir / "venv" / "bin"
        tool_bin = venv_bin / "ahmia"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        cmd = [str(tool_bin), query]

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=cmd,
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
