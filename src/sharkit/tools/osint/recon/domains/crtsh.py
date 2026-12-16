from __future__ import annotations

import json
import time
from urllib.parse import quote, urlencode

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    parse_bool,
)

CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def _certspotter_rows(domain: str) -> tuple[list[object], str | None]:
    """Cert Spotter fallback for crt.sh, normalized to crt.sh's row shape.

    Returns (rows, error). ``rows`` may be partial when a later page fails;
    the error then describes what went wrong.
    """
    rows: list[object] = []
    after = ""
    with HttpClient() as client:
        for _page in range(5):
            url = (
                f"{CERTSPOTTER_URL}?domain={quote(domain, safe='')}"
                "&include_subdomains=true&expand=dns_names"
                "&match_wildcards=true&duplicate=false"
            )
            if after:
                url += f"&after={after}"
            try:
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return rows, f"Cert Spotter request failed: {exc}"
            if resp.status_code == 429:
                return rows, (
                    "Cert Spotter rate limit reached (the keyless tier allows "
                    "100 requests/hour); try again later."
                )
            if resp.status_code != 200:
                return rows, f"Cert Spotter returned HTTP {resp.status_code}."
            try:
                page = json.loads(resp.content)
            except Exception:
                return rows, "Cert Spotter returned a non-JSON response."
            if not isinstance(page, list):
                return rows, "Unexpected Cert Spotter response shape."
            for issuance in page:
                if not isinstance(issuance, dict):
                    continue
                names = issuance.get("dns_names") or []
                rows.append(
                    {
                        "name_value": "\n".join(str(n) for n in names),
                        "not_before": issuance.get("not_before"),
                        "not_after": issuance.get("not_after"),
                    }
                )
            if not page:
                break
            last_id = page[-1].get("id") if isinstance(page[-1], dict) else None
            if not last_id or str(last_id) == after:
                break
            after = str(last_id)
    return rows, None


class CrtshTool(Tool):
    metadata = ToolMetadata(
        name="crtsh",
        description="Enumerate subdomains via crt.sh",
        category="osint.recon.domains",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=[
            "sharkit run crtsh --domain example.com",
            "sharkit run crtsh --domain example.com --source crtsh",
        ],
        tags=["certificate", "ct", "subdomains", "ssl"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "domain": OptionDefinition(
                name="domain",
                description="Bare target domain (e.g. example.com)",
                required=True,
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Max names to show in the output",
                required=False,
                default="100",
            ),
            "exclude_expired": OptionDefinition(
                name="exclude_expired",
                description="Skip certificates that already expired",
                required=False,
                default="false",
                type="bool",
            ),
            "source": OptionDefinition(
                name="source",
                description=(
                    "CT source: crt.sh, certspotter or auto"
                ),
                required=False,
                default="auto",
                choices=["auto", "crtsh", "certspotter"],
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
                error="Expected a bare domain like example.com (no scheme, path or spaces).",
            )

        try:
            limit = int((context.options.get("limit") or "100").strip())
        except ValueError:
            limit = 100
        limit = max(1, min(limit, 1000))

        source = (context.options.get("source") or "auto").strip().lower()
        if source not in ("auto", "crtsh", "certspotter"):
            source = "auto"

        params: dict[str, str] = {"q": f"%.{domain}", "output": "json"}
        if parse_bool(context.options.get("exclude_expired")):
            params["exclude"] = "expired"
        url = f"{CRTSH_URL}?{urlencode(params)}"

        # crt.sh is slow and intermittently overloaded. Its GET endpoint for
        # output=json is often broken (nginx 502) while the same query over
        # POST keeps working, so alternate both and back off between tries.
        rows: list[object] | None = None
        used_source = "crt.sh"
        last_error = "crt.sh lookup failed."
        attempts = 4 if source != "certspotter" else 0
        if attempts:
            with HttpClient() as client:
                for attempt in range(attempts):
                    if attempt:
                        time.sleep(3 * 2 ** (attempt - 1))  # 3s, 6s, 12s
                    try:
                        if attempt % 2:
                            resp = client.post(
                                CRTSH_URL, data=params, timeout=60, strict=False
                            )
                        else:
                            resp = client.get(url, timeout=60, strict=False)
                    except Exception as exc:
                        last_error = f"attempt {attempt + 1}/{attempts}: {exc}"
                        continue
                    if resp.status_code != 200:
                        last_error = (
                            f"crt.sh returned HTTP {resp.status_code} — the service "
                            f"is often busy (attempt {attempt + 1}/{attempts})."
                        )
                        continue
                    try:
                        parsed = json.loads(resp.content)
                    except Exception:
                        last_error = "crt.sh returned a non-JSON response (busy or rate-limited)."
                        continue
                    if not isinstance(parsed, list):
                        return Result(success=False, error="Unexpected crt.sh response shape.")
                    rows = parsed
                    last_error = ""
                    break

        if rows is None and source == "crtsh":
            return Result(success=False, error=last_error)

        if rows is None:
            # crt.sh failed (auto) or was not requested: fall back to Cert
            # Spotter, a second public CT log with a keyless rate-limited API.
            fallback_rows, fallback_error = _certspotter_rows(domain)
            if fallback_error and not fallback_rows:
                if source == "auto":
                    return Result(
                        success=False,
                        error=f"{last_error} Fallback also failed: {fallback_error}",
                    )
                return Result(success=False, error=fallback_error)
            rows = fallback_rows
            used_source = "Cert Spotter"
            last_error = (
                f"partial Cert Spotter data: {fallback_error}"
                if fallback_error
                else ""
            )

        if not rows:
            return Result(
                success=True,
                data={
                    "result": f"No certificates found for {domain}.",
                    "count": 0,
                    "names": [],
                },
            )

        names: set[str] = set()
        dropped = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            raw = f"{row.get('name_value') or ''}\n{row.get('common_name') or ''}"
            for token in raw.split():
                candidate = token.strip().lower().rstrip(".")
                if not candidate or candidate == "-":
                    continue
                # Keep only names belonging to the target: CT queries match
                # substrings, which drags in unrelated certificates.
                if candidate == domain or candidate.endswith(f".{domain}"):
                    names.add(candidate)
                else:
                    dropped += 1

        names.add(domain)
        sorted_names = sorted(names)

        dates: list[tuple[str, str]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            before = row.get("not_before")
            after = row.get("not_after")
            if before:
                dates.append((str(before), str(after or "")))
        lines: list[str] = []
        lines.append(f"Certificate Transparency for {domain} ({used_source})")
        if last_error:
            lines.append(f"  Note: {last_error}")
        lines.append(f"  Certificates: {len(rows)}")
        lines.append(f"  Unique names: {len(sorted_names)}")
        if dropped:
            lines.append(f"  Off-domain entries dropped: {dropped}")
        if dates:
            first = min(d[0] for d in dates)
            last = max((d[1] for d in dates if d[1]), default="")
            if last:
                lines.append(f"  Validity span: {first} .. {last}")
            else:
                lines.append(f"  First seen: {first}")
        lines.append("")
        shown = sorted_names[:limit]
        if len(sorted_names) > limit:
            header = f"Names ({len(shown)} of {len(sorted_names)}):"
        else:
            header = f"Names ({len(shown)}):"
        lines.append(header)
        lines.extend(f"  {name}" for name in shown)
        if len(sorted_names) > limit:
            lines.append(f"  ... {len(sorted_names) - limit} more (raise --limit)")

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "count": len(rows),
                "names": sorted_names,
                "dropped": dropped,
            },
        )
