from __future__ import annotations

import ipaddress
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

DOH_GOOGLE = "https://dns.google/resolve"


def reverse_name(ip: str) -> str:
    """``8.8.8.8`` -> ``8.8.8.8.in-addr.arpa`` (IPv6 uses ip6.arpa)."""
    return ipaddress.ip_address(ip).reverse_pointer


def query_ptr(client: HttpClient, name: str) -> tuple[int, list[str]]:
    """PTR records for ``name`` through Google DNS-over-HTTPS."""
    url = f"{DOH_GOOGLE}?name={quote(name, safe='.')}&type=PTR"
    resp = client.get(url, timeout=30)
    data: dict[str, Any] = json.loads(resp.content)
    status = int(data.get("Status", 0))
    names = [
        str(answer.get("data", "")).rstrip(".")
        for answer in data.get("Answer") or []
        if answer.get("type") == 12
    ]
    return status, names


def query_a(client: HttpClient, name: str) -> list[str]:
    """Every A/AAAA address published for ``name``."""
    addresses: list[str] = []
    for rtype in ("A", "AAAA"):
        url = f"{DOH_GOOGLE}?name={quote(name, safe='.')}&type={rtype}"
        resp = client.get(url, timeout=30)
        data: dict[str, Any] = json.loads(resp.content)
        for answer in data.get("Answer") or []:
            if answer.get("type") in (1, 28):
                addresses.append(str(answer.get("data", "")))
    return addresses


class IpPtrTool(Tool):
    metadata = ToolMetadata(
        name="ip_ptr",
        description="Reverse DNS with forward check",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#2980B9",
        examples=["sharkit run ip_ptr --ip 1.1.1.1"],
        tags=["ptr", "reverse-dns", "dns", "ip"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "ip": OptionDefinition(
                name="ip",
                description="IPv4 or IPv6 address to resolve backwards",
                required=True,
            ),
            "confirm": OptionDefinition(
                name="confirm",
                description="Verify each hostname points back at the IP (FCrDNS)",
                required=False,
                default="true",
                type="bool",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("ip") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'ip' is required.")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            return Result(success=False, error=f"{raw!r} is not a valid IP address.")

        name = address.reverse_pointer
        lines = [f"IP:      {address}", f"Query:   {name}"]

        with HttpClient() as client:
            try:
                status, hostnames = query_ptr(client, name)
            except Exception as exc:
                return Result(success=False, error=f"PTR query failed: {exc}")

            if status != 0 or not hostnames:
                lines.append("PTR:     none published")
                lines.append(f"Rcode:   {status} (0 = NOERROR)")
                lines.append("FCrDNS:  n/a")
                return Result(
                    success=True,
                    data={"result": "\n".join(lines), "hostnames": []},
                )

            confirmed: list[str] = []
            unconfirmed: list[str] = []
            if parse_bool(context.options.get("confirm")):
                for hostname in hostnames:
                    try:
                        forward = query_a(client, hostname)
                    except Exception:
                        forward = []
                    if str(address) in forward:
                        confirmed.append(hostname)
                    else:
                        unconfirmed.append(hostname)
            else:
                confirmed = list(hostnames)

        for hostname in confirmed:
            lines.append(f"PTR:     {hostname}  [FCrDNS ok]")
        for hostname in unconfirmed:
            lines.append(f"PTR:     {hostname}  [no matching A/AAAA record]")
        lines.append(
            f"FCrDNS:  {len(confirmed)}/{len(hostnames)} hostnames point back"
        )
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "hostnames": confirmed + unconfirmed,
            },
        )
