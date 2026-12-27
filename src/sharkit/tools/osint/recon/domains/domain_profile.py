"""Aggregate existing domain tools into one compact, pivoting report."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)
from sharkit.tools.loader import default_tools_dir, load_tool

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
MAX_LINES = 25
MAX_WORKERS = 4

# (report name, tool path/stem, option that receives the domain)
SOURCES: tuple[tuple[str, str, str], ...] = (
    ("dns_lookup", "osint/recon/domains/dns_lookup", "domain"),
    ("whois_lookup", "osint/recon/domains/whois_lookup", "query"),
    ("crtsh", "osint/recon/domains/crtsh", "domain"),
    ("ssl_check", "osint/recon/network/ssl_check", "host"),
    ("http_headers", "osint/recon/network/http_headers", "url"),
    ("wayback_check", "osint/recon/web/wayback_check", "url"),
    ("urlscan_search", "osint/recon/web/urlscan_search", "query"),
    # These two are resolved by stem: they may not ship with every install.
    ("well_known_enum", "well_known_enum", "domain"),
    ("github_commit_emails", "github_commit_emails", "domain"),
)


@dataclass(frozen=True)
class SourceRun:
    name: str
    success: bool
    text: str
    error: str
    unavailable: bool = False


def _option_value(name: str, domain: str) -> str:
    if name in ("http_headers", "wayback_check"):
        return f"https://{domain}"
    return domain


class DomainProfileTool(Tool):
    metadata = ToolMetadata(
        name="domain_profile",
        description="Aggregate public domain intelligence sources",
        category="osint.recon.domains",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#3498DB",
        examples=["sharkit run domain_profile --domain example.com"],
        tags=["domain", "profile", "aggregation", "pivots"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "domain": OptionDefinition(
                name="domain",
                description="Bare target domain (e.g. example.com)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        domain = (context.options.get("domain") or "").strip().lower().lstrip(".")
        if not domain:
            return Result(success=False, error="Option 'domain' is required.")
        if " " in domain or "/" in domain or ":" in domain:
            return Result(
                success=False,
                error="Expected a bare domain like example.com (no scheme or path).",
            )

        tools_dir = default_tools_dir()
        loaded: list[tuple[str, type, str, str]] = []
        for name, stem, option in SOURCES:
            found = load_tool(tools_dir, stem)
            if found is None:
                continue
            tool_class, path = found
            loaded.append((name, tool_class, path, option))

        def invoke(item: tuple[str, type, str, str]) -> SourceRun:
            name, tool_class, path, option = item
            child = ExecutionContext(
                tool_name=path,
                options={option: _option_value(name, domain)},
                config_dir=context.config_dir,
            )
            try:
                result = tool_class().execute(child)
            except Exception as exc:
                return SourceRun(name, False, "", str(exc))
            if result.success:
                return SourceRun(name, True, str(result.data.get("result", "")), "")
            return SourceRun(name, False, "", str(result.error or "no data"))

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            executed = [
                future.result()
                for future in [pool.submit(invoke, item) for item in loaded]
            ]
        by_name = {run.name: run for run in executed}
        # Preserve the declared source order; missing tools are unavailable.
        runs = [
            by_name.get(name) or SourceRun(name, False, "", "unavailable", True)
            for name, _, _ in SOURCES
        ]

        sources_ok: list[str] = []
        sources_failed: dict[str, str] = {}
        emails: dict[str, str] = {}
        email_sources: dict[str, list[str]] = {}
        for run in runs:
            if run.success:
                sources_ok.append(run.name)
                for email in EMAIL_RE.findall(run.text):
                    lowered = email.lower()
                    emails.setdefault(lowered, email)
                    found_sources = email_sources.setdefault(lowered, [])
                    if run.name not in found_sources:
                        found_sources.append(run.name)
            else:
                sources_failed[run.name] = run.error

        lines = [
            f"Domain profile: {domain}",
            f"  Sources: {len(runs)} | ok: {len(sources_ok)}"
            f" | failed: {len(sources_failed)}"
            f" | unavailable: {sum(run.unavailable for run in runs)}",
        ]
        for run in runs:
            lines.append(f"=== {run.name} ===")
            if not run.success:
                state = "unavailable" if run.unavailable else "failed"
                lines.append(f"  {state}: {run.error}")
                continue
            section = run.text.splitlines() or ["(no details)"]
            lines.extend(section[:MAX_LINES])
            if len(section) > MAX_LINES:
                lines.append(f"  ... {len(section) - MAX_LINES} more lines omitted")
        lines.append("--- Pivots discovered ---")
        if emails:
            for lowered in sorted(emails):
                lines.append(
                    f"  {emails[lowered]} ({', '.join(email_sources[lowered])})"
                )
        else:
            lines.append("  no email pivots found in successful sources")
        lines.append(
            "Caveat: a failed or unavailable source is not a negative result; "
            "missing data here does not prove a domain or identity is absent."
        )
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "sources_ok": sources_ok,
                "sources_failed": sources_failed,
                "emails": sorted(emails),
                "email_sources": {
                    email: list(names) for email, names in email_sources.items()
                },
            },
        )
