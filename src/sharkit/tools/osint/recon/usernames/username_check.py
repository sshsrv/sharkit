from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import quote

import httpx

from sharkit.network.feeds import FeedError, fetch_feed
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

# WhatsMyName: a community-maintained (CC BY-SA) list of sites and the exact
# request that tells "account exists" apart from "account missing".
WMN_FEED = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/master/wmn-data.json"
WMN_CACHE = "wmn-data.json"
WMN_TTL_HOURS = 24.0 * 7

DEFAULT_LIMIT = 50
MAX_SITES = 692
MAX_WORKERS = 10
PER_SITE_TIMEOUT = 8.0
BODY_LIMIT = 512 * 1024  # most detection strings sit in the head of the page


def _build_url(site: dict[str, Any], username: str) -> str | None:
    uri = site.get("uri_check")
    if not isinstance(uri, str) or not uri:
        return None
    if "{account}" in uri:
        return uri.replace("{account}", quote(username, safe=""))
    # POST sites (e.g. GraphQL APIs) have a fixed endpoint and carry the
    # username in the body template instead.
    if isinstance(site.get("post_body"), str) and site["post_body"].strip():
        return uri
    return None


def _build_body(site: dict[str, Any], username: str) -> Any:
    """POST sites carry a JSON body template with {account} inside."""
    template = site.get("post_body")
    if not isinstance(template, str) or not template.strip():
        return None
    return json.loads(template.replace("{account}", quote(username, safe="")))


def _classify(
    site: dict[str, Any], status: int, body: str, username: str
) -> str | None:
    """Return 'exists', 'missing', 'blocked' or None when inconclusive."""
    e_code = site.get("e_code")
    m_code = site.get("m_code")
    if not isinstance(e_code, int) or not isinstance(m_code, int):
        return None

    e_string = str(site.get("e_string") or "")
    m_string = str(site.get("m_string") or "")

    # The detection strings are what the dataset promises; status codes are
    # the fallback. A wrong "exists" is worse than a missed one.
    if e_string and e_string in body:
        return "exists"
    if m_string and m_string in body:
        return "missing"
    if not e_string and status == e_code:
        return "exists"
    if not m_string and status == m_code:
        return "missing"
    if status == m_code:
        # The server itself says "not found" even if the marker differs.
        return "missing"
    if status in (403, 429):
        # Almost always bot protection, not a real answer.
        return "blocked"
    if status >= 500:
        return "error"
    if 400 <= status < 500 and status != e_code:
        # Definitive client-side miss (404/410/...) on a site whose
        # "exists" answer is 200: the profile is not there.
        return "missing"
    return None


def _probe(
    client: httpx.Client, site: dict[str, Any], username: str
) -> tuple[dict[str, Any], str]:
    """Check one site. Returns (site, verdict)."""
    url = _build_url(site, username)
    if url is None:
        return site, "unsupported"
    payload = _build_body(site, username)
    try:
        resp = client.post(url, json=payload) if payload is not None else client.get(url)
    except httpx.HTTPError:
        return site, "error"
    except Exception:
        return site, "error"

    body = resp.text[:BODY_LIMIT]
    verdict = _classify(site, resp.status_code, body, username)
    return site, verdict or "unknown"


class UsernameCheckTool(Tool):
    metadata = ToolMetadata(
        name="username_check",
        description=(
            "Check usernames across 600+ sites"
        ),
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#4A7AFF",
        examples=[
            "sharkit run username_check --username alice",
            "sharkit run username_check --username alice --limit example",
        ],
        tags=["username", "social", "profiles", "osint"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Target username to hunt",
                required=True,
            ),
            "site": OptionDefinition(
                name="site",
                description="Only check sites whose name contains this substring (e.g. reddit)",
                required=False,
                default=None,
            ),
            "limit": OptionDefinition(
                name="limit",
                description=f"Maximum number of sites to check (1-{MAX_SITES})",
                required=False,
                default=str(DEFAULT_LIMIT),
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip()
        if not username:
            return Result(success=False, error="Option 'username' is required.")

        site_filter = (context.options.get("site") or "").strip().lower()
        try:
            limit = int(context.options.get("limit") or DEFAULT_LIMIT)
        except ValueError:
            limit = DEFAULT_LIMIT
        limit = max(1, min(limit, MAX_SITES))

        try:
            raw = fetch_feed(WMN_FEED, WMN_CACHE, ttl_hours=WMN_TTL_HOURS, timeout=30)
            dataset = json.loads(raw)
        except (FeedError, ValueError) as exc:
            return Result(success=False, error=f"Cannot load the WhatsMyName dataset: {exc}")

        sites = dataset.get("sites")
        if not isinstance(sites, list) or not sites:
            return Result(success=False, error="The WhatsMyName dataset has no sites.")

        selected = [
            s
            for s in sites
            if isinstance(s, dict)
            and (not site_filter or site_filter in str(s.get("name", "")).lower())
        ]
        if not selected:
            return Result(
                success=False,
                error=f"No sites match the filter {site_filter!r}.",
            )
        total_matched = len(selected)
        selected = selected[:limit]

        headers = {"Accept": "text/html,application/json,*/*"}
        results: list[tuple[str, str, str]] = []
        with (
            httpx.Client(
                headers=headers,
                follow_redirects=True,
                timeout=PER_SITE_TIMEOUT,
            ) as client,
            ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool,
        ):
            futures = {
                pool.submit(_probe, client, site, username): site
                for site in selected
            }
            for future in as_completed(futures):
                site, verdict = future.result()
                name = str(site.get("name") or "?")
                cat = str(site.get("cat") or "misc")
                results.append((name, cat, verdict))

        order = {
            "exists": 0,
            "missing": 1,
            "blocked": 2,
            "unknown": 3,
            "error": 4,
            "unsupported": 5,
        }
        results.sort(key=lambda row: (order.get(row[2], 9), row[0].lower()))

        found = [r for r in results if r[2] == "exists"]
        missing = [r for r in results if r[2] == "missing"]
        blocked = [r for r in results if r[2] == "blocked"]
        other = [r for r in results if r[2] not in ("exists", "missing", "blocked")]

        lines = [
            f"Username {username!r}: found on {len(found)} of {len(results)} sites checked",
            "",
        ]
        if found:
            lines.append("FOUND:")
            for name, cat, _verdict in found:
                lines.append(f"  {name}  [{cat}]")
            lines.append("")
        if missing:
            lines.append(
                f"Not found ({len(missing)}): " + ", ".join(n for n, _, _ in missing)
            )
        if blocked:
            lines.append(
                f"Blocked by bot protection ({len(blocked)}): "
                + ", ".join(n for n, _, _ in blocked)
            )
        if other:
            lines.append(
                f"Inconclusive ({len(other)}): "
                + ", ".join(f"{n} ({v})" for n, _, v in other)
            )
        lines.append("")
        lines.append(
            f"Source: WhatsMyName dataset ({total_matched} matching sites, "
            f"{len(selected)} checked, 10 parallel requests). "
            "'Not found' can also mean a private/renamed profile."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "username": username,
                "found": [n for n, _, _ in found],
                "checked": len(results),
                "found_count": len(found),
            },
        )
