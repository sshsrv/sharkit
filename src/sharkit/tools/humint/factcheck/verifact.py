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


class VerifactTool(Tool):
    metadata = ToolMetadata(
        name="verifact",
        description="AI fact-check for URLs and claims",
        category="humint.factcheck",
        author="sharkit",
        version="0.1.0",
        safety="moderate",
        color="#3498DB",
        install=ToolInstallSpec(
            git_url=None,
            pip_args=["git+https://github.com/AravindB98/verifact"],
        ),
        examples=["sharkit run verifact --query example"],
        tags=["fact-check", "verification", "claims", "url"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="URL or claim to analyze",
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
        tool_bin = venv_bin / "verifact"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(tool_bin), "analyze", query],
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
