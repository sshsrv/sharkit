from __future__ import annotations

import ipaddress
import json
import re
from typing import Any
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

KINDS = ("auto", "ip", "domain", "asn")
RDAP_BASE = "https://rdap.org"

_AS_RE = re.compile(r"^(?:AS)?(\d+)$", re.IGNORECASE)


def detect_kind(target: str) -> str:
    """Guess the RDAP object kind from the target itself."""
    if _AS_RE.match(target.strip()):
        return "asn"
    stripped = target.strip()
    if re.fullmatch(r"[\d.]+", stripped):
        # Dotted quad that failed parsing (e.g. 999.999.999.999): still an IP.
        return "ip"
    try:
        ipaddress.ip_address(stripped)
        return "ip"
    except ValueError:
        pass
    return "domain"


def vcard(entity: dict[str, Any]) -> str | None:
    """Human readable label for an RDAP entity (fn/org/e-mail if present)."""
    array = entity.get("vcardArray")
    if not isinstance(array, list) or len(array) < 2:
        return None
    fields = array[1]
    if not isinstance(fields, list):
        return None
    values: dict[str, str] = {}
    for field in fields:
        if not isinstance(field, list) or len(field) < 4:
            continue
        name, _, _, value = field[0], field[1], field[2], field[3]
        if isinstance(value, str) and value:
            values[str(name)] = value
    label = values.get("fn") or values.get("org")
    if not label:
        return None
    email = values.get("email")
    return f"{label} <{email}>" if email else label


class IpRdapTool(Tool):
    metadata = ToolMetadata(
        name="ip_rdap",
        description="Query RDAP for IPs, domains and ASNs",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=["sharkit run ip_rdap --target 1.1.1.1"],
        tags=["rdap", "whois", "registry", "ip"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "target": OptionDefinition(
                name="target",
                description="IP address, domain name or ASN (15169 / AS15169)",
                required=True,
            ),
            "kind": OptionDefinition(
                name="kind",
                description="RDAP object kind",
                required=False,
                default="auto",
                choices=list(KINDS),
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        target = (context.options.get("target") or "").strip()
        if not target:
            return Result(success=False, error="Option 'target' is required.")

        requested = (context.options.get("kind") or "auto").strip().lower()
        kind = detect_kind(target) if requested == "auto" else requested
        if kind == "asn":
            match = _AS_RE.match(target)
            target = match.group(1) if match else target

        # RDAP calls the object "autnum"; the tool exposes it as "asn".
        url = f"{RDAP_BASE}/{'autnum' if kind == 'asn' else kind}/{quote(target, safe='')}"
        headers = {"Accept": "application/rdap+json, application/json"}

        with HttpClient(headers=headers) as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"RDAP query failed: {exc}")

        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error=f"RDAP returned a non JSON body (status {resp.status_code})",
            )
        if not isinstance(data, dict):
            return Result(success=False, error=f"Unexpected RDAP payload: {data!r}")

        lines = [f"Target:  {target}", f"Kind:    {kind}", f"Source:  {resp.url}"]
        body = self._describe(kind, data)
        lines.extend(body or ["(RDAP returned no descriptive fields)"])

        return Result(
            success=True,
            data={"result": "\n".join(lines), "handle": str(data.get("handle") or "")},
        )

    @staticmethod
    def _describe(kind: str, data: dict[str, Any]) -> list[str]:
        lines: list[str] = []

        name = data.get("name") or data.get("ldhName")
        if name:
            lines.append(f"Name:    {name}")
        handle = data.get("handle")
        if handle:
            lines.append(f"Handle:  {handle}")

        if kind == "ip":
            start, end = data.get("startAddress"), data.get("endAddress")
            if start and end:
                lines.append(f"Range:   {start} - {end}")
            if data.get("ipVersion"):
                lines.append(f"Version: {data['ipVersion']}")
            parent = data.get("parentHandle")
            if parent:
                lines.append(f"Parent:  {parent}")
        elif kind == "asn":
            start, end = data.get("startAutnum"), data.get("endAutnum")
            if start is not None and end is not None:
                lines.append(f"Autnum:  AS{start}" + (f" - AS{end}" if end != start else ""))
        elif kind == "domain":
            for ns in data.get("nameservers") or []:
                ldh = ns.get("ldhName")
                if ldh:
                    lines.append(f"NS:      {ldh}")

        country = data.get("country")
        if country:
            lines.append(f"Country: {country}")

        status = data.get("status") or []
        if status:
            lines.append(f"Status:  {', '.join(str(s) for s in status)}")

        for event in data.get("events") or []:
            action, date = event.get("eventAction"), event.get("eventDate")
            if action and date:
                lines.append(f"Event:   {action}: {date}")

        for entity in data.get("entities") or []:
            if not isinstance(entity, dict):
                continue
            roles = ", ".join(str(r) for r in entity.get("roles") or [])
            label = vcard(entity) or entity.get("handle")
            if label:
                lines.append(f"Entity:  {roles or 'contact'}: {label}")

        for remark in data.get("remarks") or []:
            title = remark.get("title")
            description = " ".join(str(d) for d in remark.get("description") or [])
            if title or description:
                lines.append(f"Remark:  {title or ''} {description}".strip())

        port43 = data.get("port43")
        if port43:
            lines.append(f"Whois:   {port43}")

        return lines
