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


class PhoneInfogaTool(Tool):
    metadata = ToolMetadata(
        name="phoneinfoga",
        description="Gather information about phone numbers",
        category="osint.recon.phones",
        author="sundowndev",
        version="0.1.0",
        safety="safe",
        color="#2980B9",
        install=ToolInstallSpec(
            # PyPI serves a squatted 0.1 Termux script; the real tool is a Go
            # binary published as a GitHub release, so fetch it prebuilt
            # instead of requiring a Go toolchain.
            git_url=None,
            venv=False,
            release_url=(
                "https://github.com/sundowndev/phoneinfoga/releases/download/"
                "v2.11.0/phoneinfoga_{os}_{arch}.tar.gz"
            ),
            release_bin="phoneinfoga",
        ),
        examples=["sharkit run phoneinfoga --number +34123456789 --scan basic"],
        tags=["phone", "osint", "carrier", "lookup"],
    )

    def __init__(self) -> None:
        self._options = {
            "number": OptionDefinition(
                name="number",
                description="Phone number with country code (e.g. +14155552671)",
                required=True,
            ),
            "scan": OptionDefinition(
                name="scan",
                description="Scan level: basic info only or all sources",
                required=True,
                choices=["basic", "all"],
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
        phoneinfoga_bin = install_dir / "bin" / "phoneinfoga"
        if not phoneinfoga_bin.exists():
            return Result(
                success=False,
                error=f"phoneinfoga binary not found: {phoneinfoga_bin}",
            )

        number = context.options.get("number") or ""
        if not number:
            return Result(success=False, error="Option 'number' is required.")

        scan = context.options.get("scan") or "basic"
        args = ["scan", "-n", number]
        if scan == "basic":
            # PhoneInfoga 2.x removed `-s`; all scanners run by default and
            # `-D` disables the ones that need network keys/services.
            for scanner in ("numverify", "googlesearch", "ovh", "googlecse"):
                args.extend(["-D", scanner])

        return run_external_tool(
            name=name,
            color=self.metadata.color,
            cmd=[str(phoneinfoga_bin), *args],
            cwd=install_dir,
            renderer=context.renderer,
            wide=True,
        )
