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
            "sharkit run mailaccess --username alice",
        ],
        tags=["email", "login", "access", "credentials", "username"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "email": OptionDefinition(
                name="email",
                description=(
                    "Email address to investigate (or use --username, or "
                    "--name with --domain for find-email)"
                ),
                required=False,
                default=None,
            ),
            "mode": OptionDefinition(
                name="mode",
                description="Operation: investigate, harvest or find-email",
                required=False,
                default="investigate",
                choices=["investigate", "harvest", "find-email"],
            ),
            "username": OptionDefinition(
                name="username",
                description="Investigate a username/handle instead of an email",
                required=False,
                default=None,
            ),
            "name": OptionDefinition(
                name="name",
                description="Full name for --mode find-email (e.g. 'Jane Doe')",
                required=False,
                default=None,
            ),
            "domain": OptionDefinition(
                name="domain",
                description="Employer domain for find-email or harvest",
                required=False,
                default=None,
            ),
            "modules": OptionDefinition(
                name="modules",
                description="Comma-separated MailAccess modules for investigate",
                required=False,
                default=None,
            ),
            "format": OptionDefinition(
                name="format",
                description="Output format for investigate",
                required=False,
                default=None,
                choices=["table", "json", "jsonl"],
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

        install_dir = manager.install_path(name)
        venv_bin = install_dir / "venv" / "bin"
        tool_bin = venv_bin / "mailaccess"
        if not tool_bin.exists():
            return Result(success=False, error=f"Binary not found: {tool_bin}")

        email = context.options.get("email") or ""
        username = context.options.get("username") or ""
        full_name = context.options.get("name") or ""
        domain = context.options.get("domain") or ""
        mode = context.options.get("mode") or "investigate"

        if mode == "find-email":
            if not full_name or not domain:
                return Result(
                    success=False,
                    error="Options 'name' and 'domain' are required for --mode find-email.",
                )
            cmd = [str(tool_bin), "find-email", "--name", full_name, "--domain", domain]
        elif mode == "harvest":
            harvest_domain = domain or (
                email.split("@")[-1] if "@" in email else email
            )
            if not harvest_domain:
                return Result(
                    success=False,
                    error="Option 'domain' (or 'email') is required for --mode harvest.",
                )
            cmd = [str(tool_bin), "harvest-emails", "--domain", harvest_domain]
        else:
            if email and username:
                return Result(
                    success=False,
                    error="Provide either --email or --username, not both.",
                )
            if username:
                cmd = [str(tool_bin), "investigate", "--username", username]
            elif email:
                cmd = [str(tool_bin), "investigate", email]
            else:
                return Result(
                    success=False,
                    error="Option 'email' or 'username' is required.",
                )
            modules = context.options.get("modules")
            if modules:
                cmd.extend(["--modules", str(modules)])
            output_format = context.options.get("format")
            if output_format:
                cmd.extend(["--format", str(output_format)])

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=cmd,
            cwd=install_dir,
            renderer=context.renderer,
            wide=False,
        )
