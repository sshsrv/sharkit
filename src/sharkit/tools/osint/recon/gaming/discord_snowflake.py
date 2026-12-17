from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

DISCORD_EPOCH_MS = 1420070400000


class DiscordSnowflakeTool(Tool):
    metadata = ToolMetadata(
        name="discord_snowflake",
        description="Decode a Discord ID into its creation time",
        category="osint.recon.gaming",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#5865F2",
        examples=["sharkit run discord_snowflake --id 155149108183695360"],
        tags=["discord", "snowflake", "timestamp", "offline"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "id": OptionDefinition(
                name="id",
                description="Discord snowflake ID (user, server, message...)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("id") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'id' is required.")
        if not raw.isdigit() or not 17 <= len(raw) <= 20:
            return Result(success=False, error="Discord ID must be 17-20 digits.")

        value = int(raw)
        created_ms = (value >> 22) + DISCORD_EPOCH_MS
        try:
            created = datetime.fromtimestamp(created_ms / 1000, tz=UTC)
        except (ValueError, OSError, OverflowError):
            return Result(success=False, error="Invalid Discord snowflake timestamp.")

        now = datetime.now(UTC)
        if created.year < 2015 or created > now + timedelta(days=1):
            return Result(
                success=False,
                error="ID does not look like a valid Discord snowflake.",
            )

        worker = (value >> 17) & 0x1F
        process = (value >> 12) & 0x1F
        sequence = value & 0xFFF
        age_days = max(0, (now - created).days)
        lines = [
            f"Discord ID: {raw}",
            f"  Created (UTC): {created.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}",
            f"  Age: {age_days} days (~{age_days / 365.25:.2f} years)",
            f"  Worker: {worker}  Process: {process}  Sequence: {sequence}",
            "  Source: decoded locally from the snowflake (no request made).",
        ]
        return Result(success=True, data={"result": "\n".join(lines)})
