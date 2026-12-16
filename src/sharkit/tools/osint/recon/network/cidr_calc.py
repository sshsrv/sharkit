from __future__ import annotations

import ipaddress

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MAX_LISTED_SUBNETS = 16


def describe_scope(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    """Range type (private/loopback/...) plus the legacy IPv4 letter class."""
    documentation = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    ]
    if any(
        network.version == block.version
        and int(network.network_address) >= int(block.network_address)
        and int(network.broadcast_address) <= int(block.broadcast_address)
        for block in documentation
    ):
        scope = "documentation (RFC 5737 / RFC 3849)"
    elif network.is_loopback:
        scope = "loopback"
    elif network.is_link_local:
        scope = "link-local"
    elif network.is_multicast:
        scope = "multicast"
    elif network.is_private:
        scope = "private (RFC 1918 / ULA)"
    elif network.is_reserved:
        scope = "reserved"
    elif network.is_global:
        scope = "global"
    else:
        scope = "special-use"

    if isinstance(network, ipaddress.IPv4Network):
        first = int(network.network_address)
        if first < 0x80000000:
            letter = "A"
        elif first < 0xC0000000:
            letter = "B"
        elif first < 0xE0000000:
            letter = "C"
        elif first < 0xF0000000:
            letter = "D (multicast)"
        else:
            letter = "E (reserved)"
        return f"{scope}, legacy class {letter}"
    return scope


def containing_block(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The private/reserved block this network lives in, when there is one."""
    blocks = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("fc00::/7"),
    ]
    for block in blocks:
        if network.version != block.version:
            continue
        if (
            int(network.network_address) >= int(block.network_address)
            and int(network.broadcast_address) <= int(block.broadcast_address)
            and network.prefixlen > block.prefixlen
        ):
            return block
    return None


class CidrCalcTool(Tool):
    metadata = ToolMetadata(
        name="cidr_calc",
        description="Expand a CIDR into subnets/hosts",
        category="osint.recon.network",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#34495E",
        examples=["sharkit run cidr_calc --cidr 192.168.1.0/24"],
        tags=["cidr", "subnet", "netmask", "ip-range"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "cidr": OptionDefinition(
                name="cidr",
                description="Network or host: 192.168.1.53/24, 10.0.0.0/8, 2001:db8::/48",
                required=True,
            ),
            "prefix": OptionDefinition(
                name="prefix",
                description="Prefix length to apply when the input has no /len",
                required=False,
                default=None,
            ),
            "split": OptionDefinition(
                name="split",
                description="Split the block into this many equal subnets (power of two)",
                required=False,
                default="1",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("cidr") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'cidr' is required.")

        address_part, _, slash_part = raw.partition("/")
        prefix_option = (context.options.get("prefix") or "").strip()
        slash_part = slash_part.strip() or prefix_option

        try:
            address = ipaddress.ip_address(address_part.strip())
        except ValueError as exc:
            return Result(success=False, error=f"Invalid address {address_part!r}: {exc}")

        if slash_part:
            try:
                prefix = int(slash_part)
            except ValueError:
                return Result(success=False, error=f"Invalid prefix {slash_part!r}")
            max_prefix = address.max_prefixlen
            if not 0 <= prefix <= max_prefix:
                return Result(
                    success=False,
                    error=f"Prefix must be 0-{max_prefix} for IPv{address.version}",
                )
        else:
            prefix = address.max_prefixlen

        try:
            network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
        except ValueError as exc:
            return Result(success=False, error=str(exc))

        lines = [f"Input:   {raw}", f"Network: {network}"]
        lines.append(f"Version: IPv{network.version}")
        lines.append(f"Mask:    {network.netmask}")
        if isinstance(network, ipaddress.IPv4Network):
            lines.append(f"Wild:    {network.hostmask}")
            lines.append(f"Broadcast: {network.broadcast_address}")
        lines.append(f"Hosts:   {network.num_addresses} addresses")

        if isinstance(network, ipaddress.IPv4Network):
            usable = 0 if network.prefixlen >= 31 else network.num_addresses - 2
            lines.append(f"Usable:  {usable} host addresses")
            if network.prefixlen < 31:
                lines.append(
                    f"Range:   {network.network_address + 1} - "
                    f"{network.broadcast_address - 1}"
                )
            else:
                lines.append("Range:   point-to-point (/31 or /32)")

        lines.append(f"Scope:   {describe_scope(network)}")
        lines.append(f"Reverse: {network.reverse_pointer}")

        block = containing_block(network)
        if block is not None and block.prefixlen < network.prefixlen:
            lines.append(f"Inside:  {block}")

        if address in network:
            offset = int(address) - int(network.network_address)
            lines.append(
                f"Host:    {address} is inside "
                f"(offset {offset} of {network.num_addresses})"
            )

        split = (context.options.get("split") or "1").strip()
        try:
            parts = int(split)
        except ValueError:
            return Result(success=False, error=f"Invalid split {split!r}")
        if parts > 1:
            if parts < 2 or parts & (parts - 1):
                return Result(
                    success=False,
                    error=f"split must be a power of two >= 2, got {parts}",
                )
            if parts > 2 ** min(16, network.max_prefixlen - network.prefixlen):
                return Result(
                    success=False,
                    error=f"/{network.prefixlen} cannot be split into {parts} subnets",
                )
            new_prefix = network.prefixlen + parts.bit_length() - 1
            subnets = network.subnets(new_prefix=new_prefix)
            listed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            total = 0
            for subnet in subnets:
                total += 1
                if len(listed) < MAX_LISTED_SUBNETS:
                    listed.append(subnet)
            lines.append(f"Split:   {total} subnets of /{new_prefix}")
            for subnet in listed:
                lines.append(f"  {subnet}")
            if total > MAX_LISTED_SUBNETS:
                lines.append(f"  ... {total - MAX_LISTED_SUBNETS} more")

        lines.append("Offline calculation: no packet or DNS query is sent.")
        return Result(
            success=True,
            data={"result": "\n".join(lines), "network": str(network)},
        )
