from __future__ import annotations

from sharkit.tools._external import missing_tool_error, run_external_tool
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolInstallSpec,
    ToolMetadata,
    parse_bool,
)


class SherlockTool(Tool):
    metadata = ToolMetadata(
        name="sherlock",
        description="Find usernames on social networks",
        category="osint.recon.usernames",
        author="sherlock-project",
        version="0.1.0",
        safety="safe",
        color="#4A7AFF",
        install=ToolInstallSpec(
            git_url="https://github.com/sherlock-project/sherlock.git",
            pip_args=["sherlock-project"],
            ref="a38ba54fda799cd786a2ab67a50143e1a63169e6",
        ),
        examples=["sharkit run sherlock --username alice"],
        tags=["username", "social", "profiles", "accounts"],
    )

    def __init__(self) -> None:
        self._options = {
            "username": OptionDefinition(
                name="username",
                description="Target username to hunt",
                required=True,
            ),
            "timeout": OptionDefinition(
                name="timeout",
                description="Timeout per site in seconds",
                required=False,
                default=None,
            ),
            "output": OptionDefinition(
                name="output",
                description="Write results to file",
                required=False,
                default=None,
            ),
            "json": OptionDefinition(
                name="json",
                description="Export results as JSON",
                required=False,
                default="false",
                type="bool",
            ),
            "csv": OptionDefinition(
                name="csv",
                description="Export results as CSV",
                required=False,
                default="false",
                type="bool",
            ),
            "site": OptionDefinition(
                name="site",
                description="Limit to specific site(s) (comma-separated)",
                required=False,
                default=None,
            ),
            "print_found": OptionDefinition(
                name="print_found",
                description="Only print sites where the username was found",
                required=False,
                default="false",
                type="bool",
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
        sherlock_bin = install_dir / "venv" / "bin" / "sherlock"
        if not sherlock_bin.exists():
            return Result(
                success=False,
                error=f"Sherlock binary not found: {sherlock_bin}",
            )

        username = context.options.get("username") or ""
        if not username:
            return Result(success=False, error="Option 'username' is required.")

        args = [username]
        timeout = context.options.get("timeout")
        if timeout:
            args.extend(["--timeout", str(timeout)])
        output = context.options.get("output")
        if output:
            args.extend(["--output", str(output)])
        if parse_bool(context.options.get("json")):
            args.append("--json")
        if parse_bool(context.options.get("csv")):
            args.append("--csv")
        site = context.options.get("site")
        if site:
            for s in str(site).split(","):
                args.extend(["--site", s.strip()])
        if parse_bool(context.options.get("print_found")):
            args.append("--print-found")

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(sherlock_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
