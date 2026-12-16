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


class TruthCheckTool(Tool):
    metadata = ToolMetadata(
        name="truthcheck",
        description="Fact-check claims and URLs",
        category="humint.factcheck",
        author="sharkit",
        version="0.1.0",
        safety="moderate",
        color="#E74C3C",
        install=ToolInstallSpec(git_url=None, pip_args=["truthcheck"]),
        examples=[
            "sharkit run truthcheck --query example",
            "sharkit run truthcheck --query example --mode url",
        ],
        tags=["fact-check", "verification", "claims", "truth"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Claim text or URL to verify",
                required=True,
            ),
            "mode": OptionDefinition(
                name="mode",
                description="Verification mode: claim or url",
                required=False,
                default="claim",
                choices=["claim", "url"],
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

        mode = context.options.get("mode") or "claim"
        # "check" scores URLs, "verify" scores a claim (the upstream CLI has
        # no claim mode under the `check` command).
        cmd = ["check", query] if mode == "url" else ["verify", query]

        install_dir = manager.install_path(name)
        venv_bin = install_dir / "venv" / "bin"
        tool_bin = venv_bin / "truthcheck"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(tool_bin), *cmd],
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
