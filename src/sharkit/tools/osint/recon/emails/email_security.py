from __future__ import annotations

import json

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

DNS_OVER_HTTPS = "https://dns.google/resolve?name={record}&type=TXT"

DKIM_SELECTORS = [
    "default._domainkey",
    "selector1._domainkey",
    "selector2._domainkey",
    "google._domainkey",
    "k1._domainkey",
]


def _dns_query(client: HttpClient, record: str) -> list[str]:
    """Query DNS-over-HTTPS for TXT records. Returns list of TXT strings."""
    url = DNS_OVER_HTTPS.format(record=record)
    try:
        response = client.get(url, timeout=10)
        if response.status_code >= 400:
            return []
    except Exception:
        return []
    try:
        data = json.loads(response.content)
    except json.JSONDecodeError:
        return []
    answers = data.get("Answer") or []
    return [a.get("data", "") for a in answers if a.get("type") == 16]


def _check_spf(client: HttpClient, domain: str) -> tuple[bool, str]:
    records = _dns_query(client, domain)
    for record in records:
        if "v=spf1" in record:
            return True, record
    return False, ""


def _check_dmarc(client: HttpClient, domain: str) -> tuple[bool, str]:
    dmarc_domain = f"_dmarc.{domain}"
    records = _dns_query(client, dmarc_domain)
    for record in records:
        if "v=DMARC1" in record:
            return True, record
    return False, ""


def _check_dkim(client: HttpClient, domain: str, extra_selector: str = "") -> tuple[bool, str]:
    selectors = list(DKIM_SELECTORS)
    if extra_selector:
        # A user-provided selector goes first: it is the one they care about.
        selectors = [extra_selector, *(s for s in selectors if s != extra_selector)]
    for selector in selectors:
        record_name = f"{selector}.{domain}"
        records = _dns_query(client, record_name)
        for record in records:
            if "v=DKIM1" in record:
                return True, f"[selector={selector}] {record}"
    return False, ""


def _check_mta_sts(client: HttpClient, domain: str) -> tuple[str, str]:
    """MTA-STS: the TXT record declares the policy host, the HTTPS policy
    file says what to enforce. Returns (status, detail)."""
    records = _dns_query(client, f"_mta-sts.{domain}")
    declared = any("v=STSv1" in r for r in records)
    if not declared:
        return "Not Found", ""
    policy_url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        resp = client.get(policy_url, timeout=10, strict=False)
    except Exception as exc:
        return "DNS record found, policy fetch failed", str(exc)
    if resp.status_code != 200:
        return "DNS record found, policy fetch failed", f"HTTP {resp.status_code}"
    policy = resp.content.decode("utf-8", "replace").strip()
    mode = next(
        (ln.split(":", 1)[1].strip() for ln in policy.splitlines() if ln.startswith("mode:")),
        "?",
    )
    return "Found", f"mode: {mode} — {policy.replace(chr(10), ' | ')}"


def _check_tls_rpt(client: HttpClient, domain: str) -> tuple[bool, str]:
    records = _dns_query(client, f"_smtp._tls.{domain}")
    for record in records:
        if "v=TLSRPT" in record:
            return True, record
    return False, ""


def _check_bimi(client: HttpClient, domain: str) -> tuple[bool, str]:
    records = _dns_query(client, f"default._bimi.{domain}")
    for record in records:
        if "v=BIMI1" in record:
            return True, record
    return False, ""


class EmailSecurityTool(Tool):
    metadata = ToolMetadata(
        name="email_security",
        description="Email security record checker (SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI)",
        category="osint.recon.emails",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#FFD700",
    )

    def __init__(self) -> None:
        self._options = {
            "domain": OptionDefinition(
                name="domain",
                description="Target domain to check email security records",
                required=True,
            ),
            "selector": OptionDefinition(
                name="selector",
                description=(
                    "Extra DKIM selector to try (e.g. s1, mail, microsoft) "
                    "before the built-in default/selector1/selector2/google/k1"
                ),
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        domain = context.options.get("domain") or ""
        if not domain:
            return Result(success=False, error="Option 'domain' is required.")
        selector = (context.options.get("selector") or "").strip().lstrip(".")

        lines = [f"  Email Security Records for {domain}", "  " + "-" * 40]

        try:
            with HttpClient() as client:
                spf_found, spf_value = _check_spf(client, domain)
                dmarc_found, dmarc_value = _check_dmarc(client, domain)
                dkim_found, dkim_value = _check_dkim(client, domain, selector)
                mta_status, mta_detail = _check_mta_sts(client, domain)
                tls_rpt_found, tls_rpt_value = _check_tls_rpt(client, domain)
                bimi_found, bimi_value = _check_bimi(client, domain)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")

        lines.append("")
        lines.append("  SPF Record:")
        if spf_found:
            lines.append("    Status  : Found")
            lines.append(f"    Value   : {spf_value}")
        else:
            lines.append("    Status  : Not Found")

        lines.append("")
        lines.append("  DMARC Record:")
        if dmarc_found:
            lines.append("    Status  : Found")
            lines.append(f"    Value   : {dmarc_value}")
        else:
            lines.append("    Status  : Not Found")

        lines.append("")
        lines.append("  DKIM Record:")
        if dkim_found:
            lines.append("    Status  : Found")
            lines.append(f"    Value   : {dkim_value}")
        else:
            lines.append("    Status  : Not Found")

        lines.append("")
        lines.append("  MTA-STS:")
        lines.append(f"    Status  : {mta_status}")
        if mta_detail:
            lines.append(f"    Policy  : {mta_detail}")

        lines.append("")
        lines.append("  TLS-RPT (SMTP TLS reporting):")
        if tls_rpt_found:
            lines.append("    Status  : Found")
            lines.append(f"    Value   : {tls_rpt_value}")
        else:
            lines.append("    Status  : Not Found")

        lines.append("")
        lines.append("  BIMI (brand logo):")
        if bimi_found:
            lines.append("    Status  : Found")
            lines.append(f"    Value   : {bimi_value}")
        else:
            lines.append("    Status  : Not Found")

        return Result(success=True, data={"result": "\n".join(lines)})
