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


class MaigretTool(Tool):
    metadata = ToolMetadata(
        name="maigret",
        description="Find profiles (Maigret)",
        category="osint.recon.usernames",
        author="soxoj",
        version="0.1.0",
        safety="safe",
        color="#FF6B35",
        install=ToolInstallSpec(
            git_url="https://github.com/soxoj/maigret.git",
            pip_args=["maigret"],
            ref="353a766a0889814b2cc9399d89553a78c511f90b",
        ),
        examples=["sharkit run maigret --username alice"],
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
            "top_sites": OptionDefinition(
                name="top_sites",
                description="Only check top N most popular sites",
                required=False,
                default=None,
            ),
            "enrich": OptionDefinition(
                name="enrich",
                description="Fetch secondary API/JSON endpoints for more identifiers",
                required=False,
                default="false",
                type="bool",
            ),
            "tags": OptionDefinition(
                name="tags",
                description="Only check sites matching these tags (comma-separated)",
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
        maigret_bin = install_dir / "venv" / "bin" / "maigret"
        if not maigret_bin.exists():
            return Result(
                success=False,
                error=f"Maigret binary not found: {maigret_bin}",
            )

        username = context.options.get("username") or ""
        if not username:
            return Result(success=False, error="Option 'username' is required.")

        args = [username, "--no-progressbar"]
        timeout = context.options.get("timeout")
        if timeout:
            args.extend(["--timeout", str(timeout)])
        output = context.options.get("output")
        if output:
            # Renamed upstream: --folderoutput is the current spelling.
            args.extend(["--folderoutput", str(output)])
        if parse_bool(context.options.get("json")):
            # --json takes a report type in current Maigret releases.
            args.extend(["--json", "simple"])
        if parse_bool(context.options.get("csv")):
            args.append("--csv")
        site = context.options.get("site")
        if site:
            for s in str(site).split(","):
                args.extend(["--site", s.strip()])
        top_sites = context.options.get("top_sites")
        if top_sites:
            args.extend(["--top-sites", str(top_sites)])
        if parse_bool(context.options.get("enrich")):
            args.append("--enrich")
        tags = context.options.get("tags")
        if tags:
            args.extend(["--tags", str(tags)])

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(maigret_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
