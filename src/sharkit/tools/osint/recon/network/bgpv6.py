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
)

# bgpview.io shut down (the domain no longer resolves); RIPEstat is the
# public, keyless replacement.
RIPESTAT = "https://stat.ripe.net/data"


def get_json(client: HttpClient, path: str, params: str) -> dict[str, Any]:
    resp = client.get(f"{RIPESTAT}/{path}/data.json?{params}", timeout=30)
    data: Any = json.loads(resp.content)
    if not isinstance(data, dict):
        raise ValueError(f"unexpected payload from {path}")
    return data


class BGPv6Tool(Tool):
    metadata = ToolMetadata(
        name="bgpv6",
        description="IP ASN and holder via RIPEstat",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#2ECC71",
        examples=["sharkit run bgpv6 --ip 1.1.1.1"],
        tags=["bgp", "asn", "prefix", "routing"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "ip": OptionDefinition(
                name="ip",
                description="IP address to query",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        ip = (context.options.get("ip") or "").strip()
        if not ip:
            return Result(success=False, error="Option 'ip' is required.")

        lines = [f"BGP info for {ip}:"]
        asn: str | None = None

        with HttpClient() as client:
            try:
                info = get_json(client, "network-info", f"resource={ip}")
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

            if info.get("status") != "ok":
                message = "; ".join(info.get("messages") or ["unknown error"])
                return Result(success=False, error=f"API error: {message}")

            data = info.get("data") or {}
            asns = [str(a) for a in data.get("asns") or []]
            prefix = data.get("prefix")

            if asns:
                asn = asns[0]
                lines.append(f"  ASN: AS{asn}")
                if len(asns) > 1:
                    lines.append(f"  Origin ASNs: {', '.join(f'AS{a}' for a in asns)}")
            else:
                lines.append("  ASN: not announced")
            lines.append(f"  Prefix: {prefix or 'unknown'}")

            if asn is not None:
                try:
                    overview = get_json(client, "as-overview", f"resource=AS{asn}")
                    holder = (overview.get("data") or {}).get("holder")
                    if holder:
                        lines.append(f"  Holder: {holder}")
                except Exception:
                    pass  # holder is a nice-to-have

            if asn is not None and prefix:
                # RPKI origin validation for the announced prefix: does a
                # ROA authorize this ASN to announce it?
                try:
                    rpki = get_json(
                        client,
                        "rpki-validation",
                        f"resource=AS{asn}&prefix={quote(str(prefix), safe='')}",
                    )
                    rpki_status = str((rpki.get("data") or {}).get("status") or "")
                    if rpki_status:
                        roa_count = len(
                            (rpki.get("data") or {}).get("validating_roas") or []
                        )
                        detail = f" ({roa_count} ROA(s))" if roa_count else ""
                        lines.append(f"  RPKI:      {rpki_status}{detail}")
                except Exception:
                    pass  # RPKI status is a nice-to-have

        result_text = "\n".join(lines)
        return Result(
            success=True,
            data={"result": result_text, "asn": asn or "", "prefix": str(prefix or "")},
        )
