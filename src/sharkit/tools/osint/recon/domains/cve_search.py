from __future__ import annotations

import json
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.network.feeds import fetch_feed
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss?cve="
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA_API = "https://api.github.com/advisories?cve_id="


def _get_json(client: HttpClient, url: str, timeout: float = 20) -> Any:
    """Best-effort JSON GET: returns None on any failure (enrichment only)."""
    try:
        resp = client.get(url, timeout=timeout, strict=False)
        if resp.status_code != 200:
            return None
        return json.loads(resp.content)
    except Exception:
        return None


def _epss_line(client: HttpClient, cve_id: str) -> str | None:
    data = _get_json(client, f"{EPSS_API}{cve_id}")
    if not isinstance(data, dict):
        return None
    rows = data.get("data") or []
    if not rows:
        return None
    row = rows[0]
    try:
        score = float(row.get("epss", 0.0))
        percentile = float(row.get("percentile", 0.0))
    except (TypeError, ValueError):
        return None
    return f"EPSS:        {score:.5f} (percentile {percentile:.4f})"


def _kev_line(cve_id: str) -> str | None:
    """CISA Known Exploited Vulnerabilities, served from a cached feed."""
    try:
        raw = fetch_feed(KEV_FEED, "kev.json", ttl_hours=24.0)
        feed = json.loads(raw)
    except Exception:
        return None
    for item in feed.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        if item.get("cveID") != cve_id:
            continue
        added = item.get("dateAdded", "?")
        due = item.get("dueDate", "?")
        ransomware = item.get("knownRansomwareCampaignUse", "Unknown")
        product = " / ".join(
            p for p in (item.get("vendorProject"), item.get("product")) if p
        )
        detail = f"{product}, added {added}, patch due {due}"
        if ransomware == "Known":
            detail += ", ransomware use: Known"
        return f"KEV:         YES — {detail}"
    return "KEV:         no"


def _ghsa_line(client: HttpClient, cve_id: str) -> str | None:
    data = _get_json(client, f"{GHSA_API}{cve_id}")
    if not isinstance(data, list) or not data:
        return None
    adv = data[0]
    ghsa = adv.get("ghsa_id", "?")
    cvss = adv.get("cvss") or {}
    score = cvss.get("score")
    severity = adv.get("severity") or cvss.get("severity") or ""
    rating = f"{score} {severity}".strip() or "n/a"
    summary = (adv.get("summary") or "").strip()
    line = f"GHSA:        {ghsa} (CVSS {rating})"
    if summary:
        line += f" — {summary[:120]}"
    return line


class CVESearchTool(Tool):
    metadata = ToolMetadata(
        name="cve_search",
        description="Search CVEs in the NVD database",
        category="osint.recon.domains",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#C0392B",
        examples=[
            "sharkit run cve_search --query CVE-2024-3094",
            "sharkit run cve_search --query openssl --limit 5",
        ],
        tags=["vulnerability", "nvd", "cve", "exploit"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "query": OptionDefinition(
                name="query",
                description="CVE ID (e.g. CVE-2024-1234) or keyword search",
                required=True,
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Maximum number of results to return",
                required=False,
                default="10",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        query = context.options.get("query") or ""
        if not query:
            return Result(success=False, error="Option 'query' is required.")

        limit_str = context.options.get("limit") or "10"
        try:
            limit = int(limit_str)
        except ValueError:
            limit = 10

        params: dict[str, str] = {
            "resultsPerPage": str(min(limit, 50)),
        }

        if query.upper().startswith("CVE-"):
            params["cveId"] = query
        else:
            params["keywordSearch"] = query

        url = NVD_API + "?" + "&".join(f"{k}={v}" for k, v in params.items())
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error=f"Failed to parse response (status {resp.status_code})",
            )

        total = data.get("totalResults", 0)
        vulnerabilities = data.get("vulnerabilities", [])

        if not vulnerabilities:
            return Result(
                success=True,
                data={
                    "result": f"No CVEs found. Total results: {total}",
                    "items": [],
                    "count": 0,
                },
            )

        # Enrichment (EPSS / KEV / GHSA) is per-CVE: only for a direct CVE id,
        # never for keyword searches (that would fan out into many requests).
        enrich = query.upper().startswith("CVE-")
        enrich_client = HttpClient() if enrich else None

        lines: list[str] = [f"Found {total} CVE(s) (showing {len(vulnerabilities)}):"]
        items: list[dict[str, Any]] = []

        for vuln in vulnerabilities:
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "?")
            descriptions = cve.get("descriptions", [])
            description = "N/A"
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "N/A")
                    break
            else:
                if descriptions:
                    description = descriptions[0].get("value", "N/A")

            published = cve.get("published", "?")
            last_modified = cve.get("lastModified", "?")

            metrics = cve.get("metrics", {})
            cvss_score = "N/A"
            severity = "N/A"
            cvss_v31 = metrics.get("cvssMetricV31", [])
            if cvss_v31:
                cvss_data = cvss_v31[0].get("cvssData", {})
                cvss_score = str(cvss_data.get("baseScore", "N/A"))
                severity = cvss_data.get("baseSeverity", "N/A")
            else:
                cvss_v2 = metrics.get("cvssMetricV2", [])
                if cvss_v2:
                    cvss_data = cvss_v2[0].get("cvssData", {})
                    cvss_score = str(cvss_data.get("baseScore", "N/A"))
                    severity = cvss_v2[0].get("baseSeverity", "N/A")

            lines.append("")
            lines.append(f"{'=' * 60}")
            lines.append(f"CVE: {cve_id}")
            lines.append(f"Severity: {severity} (CVSS: {cvss_score})")
            lines.append(f"Published: {published}")
            lines.append(f"Last Modified: {last_modified}")
            if enrich and enrich_client is not None:
                for enrichment in (
                    _epss_line(enrich_client, cve_id),
                    _kev_line(cve_id),
                    _ghsa_line(enrich_client, cve_id),
                ):
                    if enrichment:
                        lines.append(enrichment)
            lines.append(f"Description: {description[:300]}")

            cwe_list: list[str] = []
            weaknesses = cve.get("weaknesses", [])
            if weaknesses:
                for weakness in weaknesses:
                    for desc in weakness.get("description", []):
                        val = desc.get("value", "")
                        if val:
                            cwe_list.append(val)
                if cwe_list:
                    lines.append(f"CWE: {', '.join(cwe_list[:5])}")

            unique_products: list[str] = []
            configurations = cve.get("configurations", [])
            if configurations:
                products = []
                for config in configurations:
                    for node in config.get("nodes", []):
                        for cpe_match in node.get("cpeMatch", []):
                            criteria = cpe_match.get("criteria", "")
                            if criteria:
                                parts = criteria.split(":")
                                if len(parts) >= 5:
                                    products.append(parts[4])
                unique_products = list(dict.fromkeys(products))
                if unique_products:
                    lines.append(f"Affected: {', '.join(unique_products[:5])}")

            items.append(
                {
                    "id": cve_id,
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "published": published,
                    "last_modified": last_modified,
                    "description": description,
                    "cwes": cwe_list,
                    "affected_products": unique_products,
                }
            )

        if enrich_client is not None:
            enrich_client.close()

        result_text = "\n".join(lines)
        return Result(
            success=True,
            data={
                "result": result_text,
                "items": items,
                "count": len(items),
            },
        )
