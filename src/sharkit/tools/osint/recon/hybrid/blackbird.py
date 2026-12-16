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


class BlackbirdTool(Tool):
    metadata = ToolMetadata(
        name="blackbird",
        description="Aggregate OSINT from multiple sources",
        category="osint.recon.hybrid",
        author="p1ngul1n0",
        version="0.1.0",
        safety="safe",
        color="#D0021B",
        install=ToolInstallSpec(
            git_url="https://github.com/p1ngul1n0/blackbird.git",
            requirements_file="requirements.txt",
            entry="blackbird.py",
        ),
        examples=["sharkit run blackbird --type username --query example"],
        tags=["username", "osint", "search", "profiles"],
    )

    def __init__(self) -> None:
        self._options = {
            "type": OptionDefinition(
                name="type",
                description="Search type: username or email",
                required=True,
                choices=["username", "email"],
            ),
            "query": OptionDefinition(
                name="query",
                description="Target to search (username or email)",
                required=True,
            ),
            "pdf": OptionDefinition(
                name="pdf",
                description="Export results to PDF",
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
        repo_dir = install_dir / "repo"
        venv_python = install_dir / "venv" / "bin" / "python"
        script = repo_dir / (spec.entry or "blackbird.py")
        if not script.exists():
            return Result(success=False, error=f"Entry script not found: {script}")
        stype = context.options.get("type") or ""
        query = context.options.get("query") or ""
        if not stype or not query:
            return Result(
                success=False,
                error="Both 'type' and 'query' options are required.",
            )
        args = [f"--{stype}", query]
        if parse_bool(context.options.get("pdf")):
            args.append("--pdf")
        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(venv_python), str(script), *args],
            cwd=repo_dir,
            renderer=context.renderer,
            wide=True,
        )
