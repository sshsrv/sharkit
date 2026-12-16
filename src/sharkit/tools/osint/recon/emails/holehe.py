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


class HoleheTool(Tool):
    metadata = ToolMetadata(
        name="holehe",
        description="Check email site registrations",
        category="osint.recon.emails",
        author="megadose",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        install=ToolInstallSpec(
            git_url="https://github.com/megadose/holehe.git",
            pip_args=["holehe"],
        ),
        examples=["sharkit run holehe --email user@example.com"],
        tags=["email", "accounts", "registration", "social"],
    )

    def __init__(self) -> None:
        self._options = {
            "email": OptionDefinition(
                name="email",
                description="Target email address to investigate",
                required=True,
            ),
            "timeout": OptionDefinition(
                name="timeout",
                description="Timeout per site in seconds",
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
        holehe_bin = install_dir / "venv" / "bin" / "holehe"
        if not holehe_bin.exists():
            return Result(
                success=False,
                error=f"Holehe binary not found: {holehe_bin}",
            )

        email = context.options.get("email") or ""
        if not email:
            return Result(success=False, error="Option 'email' is required.")

        args = [email]
        timeout = context.options.get("timeout")
        if timeout:
            args.extend(["--timeout", str(timeout)])

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(holehe_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
