from __future__ import annotations

import hashlib
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.tools._ratelimit import Limiter
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)
from sharkit.tools.loader import default_tools_dir, load_tool

DEFAULT_TOOLS = ("leak_check", "xposed_or_not", "psbdmp", "circl_hashlookup")
VALID_MODES = ("auto", "email", "username", "hash")
PSBDMP_NOTE = (
    "psbdmp.ws no longer resolves; the Pastebin DMP service appears offline. "
    "Use xposed_or_not or leak_check for breach data; do not treat this as no breach."
)
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"


@dataclass(frozen=True)
class CheckOutcome:
    tool: str
    status: str  # breached | clean | unavailable | inconclusive
    detail: str


def _detect_mode(query: str) -> str:
    if "@" in query:
        return "email"
    if re.fullmatch(r"[a-fA-F0-9]{32,128}", query):
        return "hash"
    return "username"


def _normalize_tools(raw: str | None, available: tuple[str, ...]) -> list[str]:
    if not raw or not raw.strip():
        return list(available)
    wanted = [part.strip() for part in raw.split(",") if part.strip()]
    return [name for name in wanted if name in available]


def _tools_for_mode(mode: str) -> tuple[str, ...]:
    if mode == "email":
        return ("leak_check", "xposed_or_not", "psbdmp")
    if mode == "username":
        return ("leak_check", "psbdmp")
    if mode == "hash":
        return ("leak_check", "circl_hashlookup")
    return DEFAULT_TOOLS


def _child_options(tool: str, query: str, mode: str) -> dict[str, str]:
    if tool == "xposed_or_not":
        return {"email": query}
    if tool == "circl_hashlookup":
        # circl_hashlookup accepts hash; for non-hash modes it is not selected.
        return {"hash": query}
    return {"query": query}


def _classify_result(tool: str, result: Result) -> CheckOutcome:
    if not result.success:
        error = result.error or "unknown error"
        lowered = error.lower()
        detail = error
        if tool == "psbdmp" and ("does not resolve" in lowered or "offline" in lowered):
            detail = f"{error} | {PSBDMP_NOTE}"
        return CheckOutcome(tool=tool, status="unavailable", detail=detail)

    data = result.data if isinstance(result.data, dict) else {}
    clean = data.get("clean_result")
    raw = clean if isinstance(clean, str) and clean.strip() else data.get("result")
    text = str(raw or "").strip()
    lowered = text.lower()

    # Explicit negative signals from known tools.
    negative_markers = (
        "no breach data found",
        "no breaches found",
        "not found in any breach",
        "breaches found: 0",
    )
    # leak_check reports "Breaches found: 0" as clean; "breaches found: 5" is positive.
    if any(marker in lowered for marker in negative_markers) and (
        "breaches found: 0" in lowered
        or "pastes found: 0" in lowered
        or "no breach" in lowered
    ):
        return CheckOutcome(tool=tool, status="clean", detail=_detail_line(text))

    # Numeric breach counts.
    breach_count = _extract_count(lowered, "breaches found")
    if breach_count is not None:
        status = "breached" if breach_count > 0 else "clean"
        return CheckOutcome(tool=tool, status=status, detail=_detail_line(text))
    paste_count = _extract_count(lowered, "pastes found")
    if paste_count is not None:
        status = "breached" if paste_count > 0 else "clean"
        return CheckOutcome(tool=tool, status=status, detail=_detail_line(text))

    # circl_hashlookup style: found/not found.
    if "not found" in lowered and tool == "circl_hashlookup":
        return CheckOutcome(tool=tool, status="clean", detail=_detail_line(text))
    if (
        tool == "circl_hashlookup"
        and text
        and ("sha" in lowered or "md5" in lowered or "ntlm" in lowered)
    ):
        return CheckOutcome(tool=tool, status="breached", detail=_detail_line(text))

    # Generic fallback: a non-empty but unclassified result is inconclusive.
    if text:
        return CheckOutcome(
            tool=tool, status="unavailable", detail=f"inconclusive: {_first_line(text)}"
        )
    return CheckOutcome(tool=tool, status="unavailable", detail="inconclusive: empty result")


def _extract_count(text: str, label: str) -> int | None:
    marker = f"{label}:"
    if marker not in text:
        return None
    tail = text.split(marker, 1)[1].strip()
    match = re.match(r"(\d+)", tail)
    if not match:
        return None
    return int(match.group(1))


def _first_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:240]
    return "(no detail)"


def _detail_line(text: str) -> str:
    """Prefer the line that actually states the breach outcome."""
    keywords = ("breach", "found", "clean", "pwned", "paste")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in lines:
        if any(keyword in line.lower() for keyword in keywords):
            return line[:240]
    return _first_line(text)


def _run_child(tool_name: str, query: str, mode: str, config_dir: Any) -> CheckOutcome:
    loaded = load_tool(default_tools_dir(), tool_name)
    if loaded is None:
        return CheckOutcome(
            tool=tool_name,
            status="unavailable",
            detail=f"tool not available: {tool_name}",
        )
    tool_class, path = loaded
    options = _child_options(tool_name, query, mode)
    context = ExecutionContext(tool_name=path, options=options, config_dir=config_dir)
    try:
        result = tool_class().execute(context)
    except Exception as exc:
        return CheckOutcome(
            tool=tool_name,
            status="unavailable",
            detail=f"execution failed: {exc}",
        )
    return _classify_result(tool_name, result)


def _hibp_range_check(query: str, config_dir: Any) -> CheckOutcome:
    """k-anonymity password exposure check (NOT a breach/account list)."""
    raw = query.strip()
    # A 40-char hex query is already a SHA-1 digest; anything else is hashed.
    if re.fullmatch(r"[0-9a-fA-F]{40}", raw):
        digest = raw.upper()
    else:
        digest = hashlib.sha1(raw.lower().encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    limiter = Limiter(config_dir, "hibp", min_interval=1.0, cooldown=60.0)
    limiter.wait()
    url = HIBP_RANGE_URL.format(prefix=prefix)
    try:
        with HttpClient() as client:
            resp = client.get(url, timeout=20, strict=False)
    except Exception as exc:
        return CheckOutcome(
            tool="hibp_password_range",
            status="unavailable",
            detail=f"range request failed: {exc}",
        )
    if resp.status_code == 429:
        limiter.note_error()
        return CheckOutcome(
            tool="hibp_password_range",
            status="unavailable",
            detail="HIBP range rate limited (HTTP 429).",
        )
    if resp.status_code != 200:
        return CheckOutcome(
            tool="hibp_password_range",
            status="unavailable",
            detail=f"HIBP range failed (HTTP {resp.status_code}).",
        )
    body = resp.content.decode("utf-8", errors="replace")
    for line in body.splitlines():
        if ":" not in line:
            continue
        hash_suffix, _, count_text = line.partition(":")
        if hash_suffix.strip().upper() == suffix:
            count = count_text.strip()
            return CheckOutcome(
                tool="hibp_password_range",
                status="breached",
                detail=(
                    f"password exposure check (k-anonymity): hash suffix seen {count} times "
                    "(not a breach list; does not identify an account)."
                ),
            )
    return CheckOutcome(
        tool="hibp_password_range",
        status="clean",
        detail=(
            "password exposure check (k-anonymity): hash suffix not found in range "
            "(not a breach list; absence is not proof of safety)."
        ),
    )


class BreachSweepTool(Tool):
    metadata = ToolMetadata(
        name="breach_sweep",
        description="Sweep breach sources for an identifier",
        category="osint.recon.leaks",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#C0392B",
        examples=[
            "sharkit run breach_sweep --query user@example.com",
            "sharkit run breach_sweep --query alice --mode username",
        ],
        tags=["breach", "leak", "email", "osint"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="Email, username, or hash to sweep",
                required=True,
            ),
            "mode": OptionDefinition(
                name="mode",
                description="Query type: auto, email, username, or hash",
                required=False,
                default="auto",
                choices=list(VALID_MODES),
            ),
            "tools": OptionDefinition(
                name="tools",
                description="Comma-separated subset of breach sources",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        query = (context.options.get("query") or "").strip()
        if not query:
            return Result(success=False, error="Option 'query' is required.")

        mode = (context.options.get("mode") or "auto").strip().lower()
        if mode not in VALID_MODES:
            return Result(
                success=False,
                error=f"Invalid mode: {mode!r} (choices: {', '.join(VALID_MODES)})",
            )
        resolved_mode = _detect_mode(query) if mode == "auto" else mode

        available = _tools_for_mode(resolved_mode)
        selected = _normalize_tools(context.options.get("tools"), available)
        # Always keep selection within the mode-safe set; if user gave garbage, fall back.
        selected = [name for name in selected if name in DEFAULT_TOOLS]
        if not selected:
            selected = list(available)

        outcomes: list[CheckOutcome] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {
                pool.submit(
                    _run_child, name, query, resolved_mode, context.config_dir
                ): name
                for name in selected
            }
            for future in as_completed(futures):
                name = futures[future]
                try:
                    outcomes.append(future.result())
                except Exception as exc:  # pragma: no cover - defensive
                    outcomes.append(
                        CheckOutcome(
                            tool=name, status="unavailable", detail=f"worker failed: {exc}"
                        )
                    )

        # Stable order by selected list.
        order = {name: idx for idx, name in enumerate(selected)}
        outcomes.sort(key=lambda item: order.get(item.tool, 999))

        # k-anonymity range check only for hash mode (per instructions).
        if resolved_mode == "hash":
            outcomes.append(_hibp_range_check(query, context.config_dir))

        summary = {"breached": 0, "clean": 0, "unavailable": 0}
        for outcome in outcomes:
            key = outcome.status if outcome.status in summary else "unavailable"
            summary[key] += 1

        lines: list[str] = []
        lines.append(f"Breach sweep: {query}")
        lines.append(f"Mode: {resolved_mode} (requested: {mode})")
        lines.append(f"Tools: {', '.join(o.tool for o in outcomes)}")
        lines.append("")
        lines.append("--- Results ---")
        for outcome in outcomes:
            lines.append(f"[{outcome.status.upper()}] {outcome.tool}: {outcome.detail}")
            if (
                outcome.tool == "psbdmp"
                and outcome.status == "unavailable"
                and PSBDMP_NOTE not in outcome.detail
            ):
                lines.append(f"  note: {PSBDMP_NOTE}")

        lines.append("")
        lines.append("--- Summary ---")
        lines.append(
            "breached={breached} clean={clean} unavailable/inconclusive={unavailable}".format(
                **summary
            )
        )
        if summary["unavailable"] > 0:
            lines.append(
                "Some sources were unavailable/inconclusive; "
                "absence of a hit is not proof of safety."
            )
        if resolved_mode == "hash":
            lines.append(
                "HIBP range check is a password exposure check (k-anonymity), "
                "not a breach list of accounts."
            )
        lines.append("No finding is proof of safety; keyless sources have gaps.")

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "query": query,
                "mode": resolved_mode,
                "results": [
                    {"tool": o.tool, "status": o.status, "detail": o.detail}
                    for o in outcomes
                ],
                "summary": summary,
            },
        )
