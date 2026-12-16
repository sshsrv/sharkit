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


class SocidExtractorTool(Tool):
    metadata = ToolMetadata(
        name="socid-extractor",
        description="Extract data from social profiles",
        category="osint.recon.usernames",
        author="soxoj",
        version="0.1.0",
        safety="safe",
        color="#1ABC9C",
        install=ToolInstallSpec(
            git_url="https://github.com/soxoj/socid-extractor.git",
            pip_args=["socid-extractor"],
        ),
        examples=["sharkit run socid-extractor --url https://example.com"],
        tags=["socid-extractor", "usernames"],
    )

    def __init__(self) -> None:
        self._options = {
            "url": OptionDefinition(
                name="url",
                description=(
                    "Profile or post URL to parse"
                ),
                required=True,
            ),
            "json": OptionDefinition(
                name="json",
                description="Emit the extracted identifiers as JSON",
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
        socid_bin = install_dir / "venv" / "bin" / "socid_extractor"
        if not socid_bin.exists():
            return Result(
                success=False,
                error=f"socid-extractor binary not found: {socid_bin}",
            )

        url = context.options.get("url") or ""
        if not url:
            return Result(success=False, error="Option 'url' is required.")

        args = ["--url", url]
        if parse_bool(context.options.get("json")):
            args.append("--json")

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(socid_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
