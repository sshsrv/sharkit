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
        examples=[
            "sharkit run socid-extractor --url https://example.com",
            "sharkit run socid-extractor --file page.html --json=true",
        ],
        tags=["socid-extractor", "usernames"],
    )

    def __init__(self) -> None:
        self._options = {
            "url": OptionDefinition(
                name="url",
                description="Profile or post URL to parse",
                required=False,
                default=None,
            ),
            "file": OptionDefinition(
                name="file",
                description="Local HTML/JSON file to parse instead of a URL",
                required=False,
                default=None,
            ),
            "cookies": OptionDefinition(
                name="cookies",
                description="Plaintext cookies for authenticated requests (a=b; c=d)",
                required=False,
                default=None,
            ),
            "cookie_jar": OptionDefinition(
                name="cookie_jar",
                description="Path to a cookie jar file for authenticated requests",
                required=False,
                default=None,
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
        file = context.options.get("file") or ""
        if url and file:
            return Result(
                success=False,
                error="Provide either --url or --file, not both.",
            )
        if not url and not file:
            return Result(
                success=False,
                error="Option 'url' or 'file' is required.",
            )

        args = ["--url", url] if url else ["--file", file]
        cookies = context.options.get("cookies")
        if cookies:
            args.extend(["--cookies", str(cookies)])
        cookie_jar = context.options.get("cookie_jar")
        if cookie_jar:
            args.extend(["--cookie-jar", str(cookie_jar)])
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
