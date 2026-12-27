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
    CONFIDENCE_RANK,
    PRESETS,
    PivotRun,
    Signal,
    collect_signals,
    dedupe_signals,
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


def _signal_maps(
    signals: list[Signal],
) -> tuple[dict[tuple[str, str], set[str]], dict[tuple[str, str], Signal]]:
    grouped: dict[tuple[str, str], set[str]] = defaultdict(set)
    best: dict[tuple[str, str], Signal] = {}
    for signal in signals:
        key = (signal.kind, signal.value)
        grouped[key].add(signal.source)
        current = best.get(key)
        if current is None or CONFIDENCE_RANK.get(
            signal.confidence, 0
        ) > CONFIDENCE_RANK.get(current.confidence, 0):
            best[key] = signal
    return grouped, best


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

        left_all = collect_signals(left_runs)
        right_all = collect_signals(right_runs)
        left_sources, left_best = _signal_maps(dedupe_signals(left_all))
        right_sources, right_best = _signal_maps(dedupe_signals(right_all))

        shared = sorted(set(left_sources) & set(right_sources))
        scored: list[tuple[str, str, str, float]] = []
        score = 0.0
        for kind, value in shared:
            base = WEIGHTS.get(kind, 2)
            left_conf = left_best[(kind, value)].confidence
            right_conf = right_best[(kind, value)].confidence
            # Conservative: use the weaker side's confidence for scoring.
            conf = (
                left_conf
                if CONFIDENCE_RANK.get(left_conf, 0)
                <= CONFIDENCE_RANK.get(right_conf, 0)
                else right_conf
            )
            mult = 1.0 if conf == "high" else 0.5 if conf == "medium" else 0.25
            is_weak_quality = base < 10
            # Skip weak-quality matches supported only by a single medium source.
            support_count = len(left_sources[(kind, value)]) + len(
                right_sources[(kind, value)]
            )
            only_one_medium = conf == "medium" and support_count <= 2
            if is_weak_quality and only_one_medium:
                continue
            scored.append((kind, value, conf, base * mult))
            score += base * mult

        final_score = min(100, int(round(score)))
        # Keep score consistent with shown matches.
        if not scored:
            final_score = 0

        lines = [
            f"Correlation: @{left} vs @{right}",
            f"Preset: {preset} | left: {_summarize(left_runs)} | right: {_summarize(right_runs)}",
            "",
        ]
        if scored:
            lines.append(f"Shared identifiers ({len(scored)}):")
            for kind, value, conf, _weighted in scored:
                base = WEIGHTS.get(kind, 2)
                strength = "strong" if base >= 20 else "medium" if base >= 10 else "weak"
                left_from = ", ".join(sorted(left_sources[(kind, value)]))
                right_from = ", ".join(sorted(right_sources[(kind, value)]))
                lines.append(
                    f"  [{strength:6}] {kind}: {value} "
                    f"[{conf}] ({left_from} <-> {right_from})"
                )
        else:
            lines.append("Shared identifiers: none found.")

        lines.extend(
            [
                "",
                f"Unique identifiers: left {len(left_sources)}, right {len(right_sources)}",
                f"Score: {final_score}/100 ({_strength(final_score)} overlap)",
                "Weights: pgp 30, crypto 25, email 20, did 15, handle 12, "
                "avatar 10, url 6, name 5, location 4. "
                "Confidence multiplier: high x1.0, medium x0.5.",
                "",
                "Caveat: shared identifiers are investigative leads, not proof of the "
                "same person. Generic platform assets and quoted handles are filtered, "
                "but matches can still be reused, quoted or impersonated; "
                "verify any match with a second source.",
            ]
        )
        return Result(success=True, data={"result": "\n".join(lines)})
