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
    PivotRun,
    Signal,
    collect_signals,
    run_pivots,
)

WEIGHTS: dict[str, int] = {
    "pgp": 30,
    "crypto": 25,
    "email": 20,
    "did": 15,
    "handle": 12,
    "avatar": 10,
    "url": 6,
    "name": 5,
    "location": 4,
}


def _strength(score: int) -> str:
    if score == 0:
        return "none"
    if score < 25:
        return "weak"
    if score < 50:
        return "low"
    if score < 75:
        return "moderate"
    return "strong"


def _sources(signals: list[Signal]) -> dict[tuple[str, str], set[str]]:
    grouped: dict[tuple[str, str], set[str]] = defaultdict(set)
    for signal in signals:
        grouped[(signal.kind, signal.value)].add(signal.source)
    return grouped


def _summarize(runs: list[PivotRun]) -> str:
    ok = sum(1 for run in runs if run.success)
    return f"{ok}/{len(runs)} sources answered"


class ProfileCorrelateTool(Tool):
    metadata = ToolMetadata(
        name="profile_correlate",
        description="Compare two handles for shared identifiers",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#8E44AD",
        examples=[
            "sharkit run profile_correlate --left alice --right alice_alt",
            "sharkit run profile_correlate --left alice --right bob --preset all",
        ],
        tags=["profile", "correlation", "pivot", "osint"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "left": OptionDefinition(
                name="left",
                description="First username/handle to compare",
                required=True,
            ),
            "right": OptionDefinition(
                name="right",
                description="Second username/handle to compare",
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
        left = (context.options.get("left") or "").strip().lstrip("@")
        right = (context.options.get("right") or "").strip().lstrip("@")
        if not left or not right:
            return Result(
                success=False,
                error="Options 'left' and 'right' are both required.",
            )
        if left.lower() == right.lower():
            return Result(
                success=False,
                error="Provide two different handles to compare.",
            )

        preset = context.options.get("preset") or "social"
        explicit = context.options.get("tools") or ""
        config_dir = context.config_dir
        left_runs = run_pivots(left, preset, explicit, config_dir)
        right_runs = run_pivots(right, preset, explicit, config_dir)
        if not left_runs or not right_runs:
            return Result(success=False, error="No usable pivot tools were selected.")

        left_signals = _sources(collect_signals(left_runs))
        right_signals = _sources(collect_signals(right_runs))
        shared = sorted(set(left_signals) & set(right_signals))
        matched_kinds = {kind for kind, _ in shared}
        score = min(100, sum(WEIGHTS.get(kind, 2) for kind in matched_kinds))

        lines = [
            f"Correlation: @{left} vs @{right}",
            f"Preset: {preset} | left: {_summarize(left_runs)} | right: {_summarize(right_runs)}",
            "",
        ]
        if shared:
            lines.append(f"Shared identifiers ({len(shared)}):")
            for kind, value in shared:
                weight = WEIGHTS.get(kind, 2)
                strength = "strong" if weight >= 20 else "medium" if weight >= 10 else "weak"
                left_from = ", ".join(sorted(left_signals[(kind, value)]))
                right_from = ", ".join(sorted(right_signals[(kind, value)]))
                lines.append(
                    f"  [{strength:6}] {kind}: {value} "
                    f"({left_from} <-> {right_from})"
                )
        else:
            lines.append("Shared identifiers: none found.")

        lines.extend(
            [
                "",
                f"Unique identifiers: left {len(left_signals)}, right {len(right_signals)}",
                f"Score: {score}/100 ({_strength(score)} overlap)",
                "Weights: pgp 30, crypto 25, email 20, did 15, handle 12, "
                "avatar 10, url 6, name 5, location 4.",
                "",
                "Caveat: shared identifiers are investigative leads, not proof of the "
                "same person. Handles can be reused, quoted or impersonated; "
                "verify any match with a second source.",
            ]
        )
        return Result(success=True, data={"result": "\n".join(lines)})
