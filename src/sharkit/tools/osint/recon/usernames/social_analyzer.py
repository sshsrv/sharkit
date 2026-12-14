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


class SocialAnalyzerTool(Tool):
    metadata = ToolMetadata(
        name="social-analyzer",
        description="Social Analyzer — find profiles across 400+ social networks",
        category="osint.recon.usernames",
        author="qeeqbox",
        version="0.1.0",
        safety="safe",
        color="#8E44AD",
        install=ToolInstallSpec(
            git_url="https://github.com/qeeqbox/social-analyzer.git",
            pip_args=["social-analyzer"],
        ),
    )

    def __init__(self) -> None:
        self._options = {
            "username": OptionDefinition(
                name="username",
                description="Target username to search",
                required=True,
            ),
            "timeout": OptionDefinition(
                name="timeout",
                description=(
                    "Delay between site checks in seconds (upstream "
                    "--timeout; higher values make the scan slower)"
                ),
                required=False,
                default=None,
            ),
        }

    def get_metadata(self) -> ToolMetadata:
        return self.metadata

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
        spec = self.metadata.install
        if spec is None:
            return Result(success=False, error="Tool has no install spec.")

        install_dir = manager.install_path(name)
        social_analyzer_bin = install_dir / "venv" / "bin" / "social-analyzer"
        if not social_analyzer_bin.exists():
            return Result(
                success=False,
                error=f"social-analyzer binary not found: {social_analyzer_bin}",
            )

        username = context.options.get("username") or ""
        if not username:
            return Result(success=False, error="Option 'username' is required.")

        args = ["--username", username, "--output", "json"]
        timeout = context.options.get("timeout")
        if timeout:
            args.extend(["--timeout", str(timeout)])

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(social_analyzer_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
