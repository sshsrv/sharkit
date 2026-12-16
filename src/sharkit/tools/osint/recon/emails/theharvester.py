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


class TheHarvesterTool(Tool):
    metadata = ToolMetadata(
        name="theharvester",
        description="Harvest emails, subdomains and IPs",
        category="osint.recon.emails",
        author="laramies",
        version="0.1.0",
        safety="safe",
        color="#F39C12",
        install=ToolInstallSpec(
            git_url="https://github.com/laramies/theHarvester.git",
            # PyPI serves a 0.0.1 stub with no code; the checkout is the
            # real package and declares the theHarvester console script.
            pip_install_repo=True,
        ),
        examples=[
            "sharkit run theharvester --domain example.com",
            "sharkit run theharvester --domain example.com --limit example",
        ],
        tags=["email", "domain", "harvest", "subdomains"],
    )

    def __init__(self) -> None:
        self._options = {
            "domain": OptionDefinition(
                name="domain",
                description="Target domain to harvest",
                required=True,
            ),
            "source": OptionDefinition(
                name="source",
                description=(
                    "Comma-separated sources or capabilities (\"all\" by default)"
                ),
                required=False,
                default="all",
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Limit results per source",
                required=False,
                default="500",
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
        theharvester_bin = install_dir / "venv" / "bin" / "theHarvester"
        if not theharvester_bin.exists():
            return Result(
                success=False,
                error=f"theHarvester binary not found: {theharvester_bin}",
            )

        domain = context.options.get("domain") or ""
        if not domain:
            return Result(success=False, error="Option 'domain' is required.")

        source = context.options.get("source") or "all"
        limit = context.options.get("limit") or "500"

        args = ["-d", domain, "-b", source, "-l", limit]

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(theharvester_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
