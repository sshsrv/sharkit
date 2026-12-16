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


class ScweetTool(Tool):
    metadata = ToolMetadata(
        name="scweet",
        description="Scrape Twitter/X via Scweet",
        category="osint.gather",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#1ABC9C",
        install=ToolInstallSpec(git_url=None, pip_args=["Scweet"]),
        examples=[
            "sharkit run scweet --query example",
            "sharkit run scweet --query example --limit example",
        ],
        tags=["twitter", "x", "scrape", "social"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Search query for Twitter/X",
                required=True,
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Maximum number of results to return",
                required=False,
                default="100",
            ),
            "auth_token": OptionDefinition(
                name="auth_token",
                description=(
                    "X auth_token cookie (required by Scweet)"
                ),
                required=False,
                default=None,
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

        limit = context.options.get("limit") or "100"

        install_dir = manager.install_path(name)
        venv_bin = install_dir / "venv" / "bin"
        tool_bin = venv_bin / "scweet"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        cmd = [str(tool_bin)]
        auth_token = context.options.get("auth_token")
        if auth_token:
            cmd.extend(["--auth-token", auth_token])
        cmd.extend(["search", query, "--limit", limit])

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=cmd,
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
