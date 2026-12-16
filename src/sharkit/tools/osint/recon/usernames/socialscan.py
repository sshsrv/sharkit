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


class SocialScanTool(Tool):
    metadata = ToolMetadata(
        name="socialscan",
        description="Check social account registration",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        install=ToolInstallSpec(git_url=None, pip_args=["socialscan"]),
        examples=["sharkit run socialscan --query example"],
        tags=["username", "email", "availability", "social"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Email address or username to search (auto-detected)",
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
        tool_bin = venv_bin / "socialscan"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        # socialscan v2+ takes the query positionally and auto-detects
        # email vs username by format (no --emails/--users flags).
        cmd = [str(tool_bin), query]

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=cmd,
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
