from __future__ import annotations

import json
import re
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

OSV_QUERY = "https://api.osv.dev/v1/query"
_ID = re.compile(
    r"^(CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|OSV-\d+-\d+|PYSEC-\d+-\d+)$", re.IGNORECASE
)
_ECOSYSTEMS = [
    "PyPI",
    "npm",
    "Go",
    "crates.io",
    "Maven",
    "NuGet",
    "Debian",
    "Alpine",
]


class OSVCheckTool(Tool):
    metadata = ToolMetadata(
        name="osv_check",
        description="Check packages/CVEs on OSV.dev",
        category="osint.recon.domains",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#C0392B",
        examples=[
            "sharkit run osv_check --target requests --ecosystem PyPI --version 2.31.0",
            "sharkit run osv_check --target CVE-2024-3094",
        ],
        tags=["vulnerability", "dependency", "cve", "audit"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "target": OptionDefinition(
                name="target",
                description="Package name, version, CVE/GHSA/OSV id or purl",
                required=True,
            ),
            "ecosystem": OptionDefinition(
                name="ecosystem",
                description="Package ecosystem for name lookups",
                required=False,
                default="PyPI",
                choices=_ECOSYSTEMS,
            ),
            "version": OptionDefinition(
                name="version",
                description="Package version to check (all versions if omitted)",
                required=False,
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Maximum advisories to show",
                required=False,
                default="10",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        target = (context.options.get("target") or "").strip()
        if not target:
            return Result(success=False, error="Option 'target' is required.")

        ecosystem = context.options.get("ecosystem") or "PyPI"
        version = (context.options.get("version") or "").strip()
        query: dict[str, Any]
        if _ID.match(target):
            query = {"id": target.upper()}
        else:
            package: dict[str, str] = {"name": target, "ecosystem": ecosystem}
            if version:
                package["version"] = version
            query = {"package": package}

        with HttpClient() as client:
            try:
                response = client.post_json(OSV_QUERY, query, timeout=20)
            except Exception as exc:
                return Result(success=False, error=f"OSV query failed: {exc}")

        try:
            payload = json.loads(response.content)
        except Exception:
            return Result(
                success=False,
                error=f"Invalid OSV response (status {response.status_code})",
            )

        vulns = payload.get("vulns") or []
        try:
            limit = max(1, min(int(context.options.get("limit") or 10), 50))
        except ValueError:
            limit = 10

        lines = [
            f"OSV advisories for {target}: {len(vulns)} (showing {min(limit, len(vulns))})"
        ]
        items: list[dict[str, Any]] = []
        for vuln in vulns[:limit]:
            advisory_id = vuln.get("id", "?")
            aliases_list = [str(a) for a in (vuln.get("aliases") or [])]
            aliases = ", ".join(aliases_list[:4])
            summary = (vuln.get("summary") or "").strip().replace("\n", " ")
            severity = (vuln.get("database_specific") or {}).get("severity") or ""
            if not severity and vuln.get("severity"):
                severity = str((vuln["severity"][0] or {}).get("score", ""))
            lines.append(f"- {advisory_id}" + (f" ({severity})" if severity else ""))
            if aliases:
                lines.append(f"  aliases: {aliases}")
            if summary:
                lines.append(f"  {summary[:200]}")
            ranges: list[str] = []
            for affected in vuln.get("affected") or []:
                for item in affected.get("ranges") or []:
                    for event in item.get("events") or []:
                        for key, value in event.items():
                            if key in ("introduced", "fixed", "last_affected") and value:
                                ranges.append(f"{key}={value}")
            if ranges:
                lines.append(f"  ranges: {', '.join(dict.fromkeys(ranges))[:200]}")
            items.append(
                {
                    "id": advisory_id,
                    "severity": severity,
                    "summary": summary,
                    "aliases": aliases_list,
                    "ranges": list(dict.fromkeys(ranges)),
                }
            )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "count": len(vulns),
                "items": items,
            },
        )
