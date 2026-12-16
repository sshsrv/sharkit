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


class MailAccessTool(Tool):
    metadata = ToolMetadata(
        name="mailaccess",
        description="Investigate emails (MailAccess)",
        category="osint.recon.emails",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#F39C12",
        install=ToolInstallSpec(git_url=None, pip_args=["mailaccess"]),
        examples=[
            "sharkit run mailaccess --email user@example.com",
            "sharkit run mailaccess --email user@example.com --mode harvest",
        ],
        tags=["email", "login", "access", "credentials"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "email": OptionDefinition(
                name="email",
                description="Email address to investigate",
                required=True,
            ),
            "mode": OptionDefinition(
                name="mode",
                description="Operation mode: investigate or harvest",
                required=False,
                default="investigate",
                choices=["investigate", "harvest"],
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

        email = context.options.get("email") or ""
        if not email:
            return Result(success=False, error="Option 'email' is required.")

        install_dir = manager.install_path(name)
        venv_bin = install_dir / "venv" / "bin"
        tool_bin = venv_bin / "mailaccess"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        mode = context.options.get("mode") or "investigate"
        if mode == "investigate":
            cmd = [str(tool_bin), "investigate", email]
        else:
            domain = email.split("@")[-1] if "@" in email else email
            cmd = [str(tool_bin), "harvest-emails", "--domain", domain]

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=cmd,
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
