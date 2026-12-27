from __future__ import annotations

from collections import defaultdict

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)
from sharkit.tools.osint.recon.usernames._profile import (
    PRESETS,
    collect_signals,
    dedupe_signals,
    run_pivots,
)


class ProfileReportTool(Tool):
    metadata = ToolMetadata(
        name="profile_report",
        description="Aggregate keyless lookups into one profile",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#8E44AD",
        examples=[
            "sharkit run profile_report --identifier alice",
            "sharkit run profile_report --identifier alice --preset all",
        ],
        tags=["profile", "aggregate", "pivot", "osint"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "identifier": OptionDefinition(
                name="identifier",
                description="Username/handle to profile (platform-agnostic)",
                required=True,
            ),
            "preset": OptionDefinition(
                name="preset",
                description="Pivot set: social, gaming, accounts or all",
                required=False,
                default="social",
                choices=list(PRESETS),
            ),
            "tools": OptionDefinition(
                name="tools",
                description="Comma-separated tool names, overrides --preset",
                required=False,
                default=None,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        identifier = (context.options.get("identifier") or "").strip().lstrip("@")
        if not identifier:
            return Result(success=False, error="Option 'identifier' is required.")

        preset = context.options.get("preset") or "social"
        explicit = context.options.get("tools") or ""
        config_dir = context.config_dir
        runs = run_pivots(identifier, preset, explicit, config_dir)

        if not runs:
            return Result(success=False, error="No usable pivot tools were selected.")

        ok = [run for run in runs if run.success]
        failed = [run for run in runs if not run.success]
        lines = [
            f"Unified profile: {identifier}",
            f"Preset: {preset} | tools: {len(runs)} | ok: {len(ok)} | unavailable: {len(failed)}",
            "",
        ]
        for run in runs:
            lines.append(f"=== {run.name} ===")
            if run.success:
                text = run.text.strip()
                lines.append(text if text else "(no data returned)")
            else:
                lines.append(f"unavailable: {run.error}")
            lines.append("")

        all_signals = collect_signals(runs)
        deduped = dedupe_signals(all_signals)

        # Source agreement: count distinct sources per (kind, value) from raw signals.
        agreement: dict[tuple[str, str], set[str]] = defaultdict(set)
        for signal in all_signals:
            agreement[(signal.kind, signal.value)].add(signal.source)

        if deduped:
            lines.append("--- Consolidated identifiers ---")
            by_kind: dict[str, list[tuple[str, str, str, int]]] = defaultdict(list)
            for signal in deduped:
                sources = agreement[(signal.kind, signal.value)]
                by_kind[signal.kind].append(
                    (signal.value, signal.source, signal.confidence, len(sources))
                )
            for kind in sorted(by_kind):
                entries = sorted(by_kind[kind], key=lambda item: item[0])
                rendered = [
                    f"{value} ({source}) [{confidence}]"
                    for value, source, confidence, _count in entries[:8]
                ]
                lines.append(f"  {kind}: {'; '.join(rendered)}")
            lines.append("")
            lines.append("Source agreement:")
            for kind in sorted(by_kind):
                entries = sorted(by_kind[kind], key=lambda item: item[0])
                parts = [f"{value}={count}" for value, _s, _c, count in entries[:8]]
                lines.append(f"  {kind}: {', '.join(parts)}")
            lines.append("")

        if failed:
            lines.append("Unavailable sources: " + ", ".join(run.name for run in failed))
        lines.append(
            "Sources are public and unauthenticated; a failed lookup is not a negative result."
        )
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "signals": [
                    {
                        "kind": s.kind,
                        "value": s.value,
                        "source": s.source,
                        "confidence": s.confidence,
                    }
                    for s in deduped
                ],
                "sources_ok": [run.name for run in ok],
                "sources_failed": [run.name for run in failed],
            },
        )
