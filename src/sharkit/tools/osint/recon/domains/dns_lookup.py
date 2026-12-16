from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    parse_bool,
)

DNS_TYPES = ("ALL", "A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "CAA")
DNS_TYPE_MAP = {"ALL": "255"}
DNS_RECORD_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    13: "HINFO",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    39: "DNAME",
    43: "DS",
    46: "RRSIG",
    48: "DNSKEY",
    52: "TLSA",
    65: "HTTPS",
    257: "CAA",
}
DNS_RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
    6: "YXDOMAIN",
    7: "YXRRSET",
    8: "NXRRSET",
    9: "NOTAUTH",
    10: "NOTZONE",
}

# Types to query when ALL is requested (for Cloudflare workaround)
ALL_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "CAA"]

# All four speak the standard JSON API (dns.google style). Cloudflare and
# the Asian resolvers do not support type=ANY, Google does.
PROVIDERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/resolve",
    "alidns": "https://dns.alidns.com/resolve",
    "dohpub": "https://doh.pub/dns-query",
}


class DNSLookupTool(Tool):
    metadata = ToolMetadata(
        name="dns_lookup",
        description="Resolve DNS via public DoH",
        category="osint.recon.domains",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#4A9EFF",
        examples=[
            "sharkit run dns_lookup --domain example.com --type A",
            "sharkit run dns_lookup --domain example.com --type MX",
        ],
        tags=["dns", "records", "resolve", "nameserver"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "domain": OptionDefinition(
                name="domain",
                description="Target domain to query",
                required=True,
            ),
            "type": OptionDefinition(
                name="type",
                description="DNS record type (ALL returns every type)",
                required=False,
                default="ALL",
                choices=list(DNS_TYPES),
            ),
            "provider": OptionDefinition(
                name="provider",
                description="DNS-over-HTTPS provider",
                required=False,
                default="cloudflare",
                choices=list(PROVIDERS),
            ),
            "propagation": OptionDefinition(
                name="propagation",
                description=(
                    "Compare resolvers and report consensus/DNSSEC"
                ),
                required=False,
                default="false",
                type="bool",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def _query(
        self, client: HttpClient, base_url: str, domain: str, rtype: str
    ) -> tuple[int, list[dict[str, Any]]]:
        """Query DNS and return (status, answers)."""
        url = f"{base_url}?name={quote(domain, safe='.')}&type={quote(rtype, safe='')}"
        resp = client.get(url, timeout=30)
        data: dict[str, Any] = json.loads(resp.content)
        status = int(data.get("Status", 0))
        answers: list[dict[str, Any]] = data.get("Answer") or []
        return status, answers

    def _query_one(
        self, base_url: str, domain: str, rtype: str
    ) -> tuple[list[str], bool, str]:
        """Propagation query: (answer values, DNSSEC AD flag, error)."""
        url = f"{base_url}?name={quote(domain, safe='.')}&type={quote(rtype, safe='')}"
        try:
            with HttpClient(headers={"Accept": "application/dns-json"}) as client:
                resp = client.get(url, timeout=15, strict=False)
        except Exception as exc:
            return [], False, str(exc)
        if resp.status_code != 200:
            return [], False, f"HTTP {resp.status_code}"
        try:
            data: dict[str, Any] = json.loads(resp.content)
        except Exception:
            return [], False, "non-JSON response"
        answers = data.get("Answer") or []
        values = sorted(
            str(a.get("data", "")) for a in answers if isinstance(a, dict)
        )
        return values, bool(data.get("AD", False)), ""

    def _propagation(self, domain: str, record_type: str) -> Result:
        rtype = "A" if record_type == "ALL" else record_type
        rows: list[tuple[str, list[str], bool, str]] = []
        for name, base_url in PROVIDERS.items():
            values, ad, error = self._query_one(base_url, domain, rtype)
            rows.append((name, values, ad, error))

        lines = [
            f"DNS propagation for {domain} ({rtype}) across {len(rows)} resolvers:",
            "",
        ]
        distinct: list[frozenset[str]] = []
        answered = 0
        dnssec_validated: list[str] = []
        for name, values, ad, error in rows:
            if error:
                lines.append(f"  {name:<11}: error ({error})")
                continue
            answered += 1
            answer = ", ".join(values) if values else "(no answers)"
            flag = "AD=yes, DNSSEC validated" if ad else "AD=no"
            lines.append(f"  {name:<11}: {answer}   [{flag}]")
            if ad:
                dnssec_validated.append(name)
            if values:
                key = frozenset(values)
                if key not in distinct:
                    distinct.append(key)

        if answered == 0:
            return Result(
                success=True,
                data={
                    "result": f"Every resolver failed for {domain} ({rtype}).",
                    "consensus": False,
                    "items": [],
                    "count": 0,
                },
            )

        lines.append("")
        if len(distinct) <= 1 and answered == len(rows):
            lines.append(
                f"Consensus: identical answers from all {answered} resolvers."
            )
            consensus = True
        elif len(distinct) <= 1:
            lines.append(
                f"Consensus: identical answers from {answered}/{len(rows)} "
                "resolvers (the rest failed)."
            )
            consensus = True
        else:
            lines.append(
                f"Divergence: {len(distinct)} different answer sets across "
                f"{answered} resolvers — possible propagation lag, split-horizon "
                "DNS or poisoning."
            )
            consensus = False
        if dnssec_validated:
            lines.append(
                f"DNSSEC: validated by {', '.join(dnssec_validated)}."
            )
        else:
            lines.append("DNSSEC: no resolver reported a validated (AD) answer.")

        items = [
            {
                "resolver": name,
                "answers": values,
                "dnssec_validated": ad,
                "error": error,
            }
            for name, values, ad, error in rows
        ]
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "consensus": consensus,
                "items": items,
                "count": len(items),
            },
        )

    def execute(self, context: ExecutionContext) -> Result:
        domain = context.options.get("domain") or ""
        if not domain:
            return Result(success=False, error="Option 'domain' is required.")

        record_type = context.options.get("type") or "ALL"
        provider = context.options.get("provider") or "cloudflare"
        base_url = PROVIDERS.get(provider, PROVIDERS["cloudflare"])

        if parse_bool(context.options.get("propagation")):
            return self._propagation(domain, record_type)

        headers = {"Accept": "application/dns-json"}
        client = HttpClient(headers=headers)

        try:
            all_answers: list[dict[str, Any]] = []
            worst_status = 0

            if record_type == "ALL" and provider != "google":
                # Only Google's endpoint supports type=ANY (255) — the rest
                # need one query per type.
                for t in ALL_TYPES:
                    status, answers = self._query(client, base_url, domain, t)
                    if status != 0 and worst_status == 0:
                        worst_status = status
                    all_answers.extend(answers)
            elif record_type == "ALL":
                # Google supports type=255
                status, answers = self._query(client, base_url, domain, "255")
                worst_status = status
                all_answers.extend(answers)
            else:
                api_type = DNS_TYPE_MAP.get(record_type, record_type)
                status, answers = self._query(client, base_url, domain, api_type)
                worst_status = status
                all_answers.extend(answers)

        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        finally:
            client.close()

        if worst_status != 0:
            rcode_name = DNS_RCODE_NAMES.get(worst_status, f"UNKNOWN({worst_status})")
            if not all_answers:
                msg = f"DNS query returned {rcode_name}"
                msg += f" (status {worst_status}) for {domain}."
                return Result(
                    success=True,
                    data={"result": msg, "items": [], "count": 0},
                )

        if not all_answers:
            return Result(
                success=True,
                data={
                    "result": f"No {record_type} records found for {domain}.",
                    "items": [],
                    "count": 0,
                },
            )

        # Deduplicate answers (Cloudflare ALL queries may overlap)
        seen: set[tuple[Any, Any, Any]] = set()
        unique: list[dict[str, Any]] = []
        for ans in all_answers:
            key = (ans.get("name"), ans.get("type"), ans.get("data"))
            if key not in seen:
                seen.add(key)
                unique.append(ans)

        lines: list[str] = []
        items: list[dict[str, Any]] = []
        for ans in unique:
            name = ans.get("name", "?").rstrip(".")
            ttl = ans.get("TTL", "?")
            rtype_num = ans.get("type", 0)
            rtype = DNS_RECORD_NAMES.get(rtype_num, str(rtype_num))
            rdata = ans.get("data", "?")
            lines.append(f"  {name}  {rtype:<8}  TTL={ttl}  {rdata}")
            items.append(
                {
                    "name": name,
                    "type": rtype,
                    "value": rdata,
                    "ttl": ttl,
                }
            )

        header = f"{record_type} records for {domain} ({provider})"
        result_text = header + "\n" + "\n".join(lines)
        return Result(
            success=True,
            data={
                "result": result_text,
                "items": items,
                "count": len(items),
            },
        )
