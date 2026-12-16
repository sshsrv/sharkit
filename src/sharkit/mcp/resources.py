"""Read-only documentation exposed as MCP resources.

Resources let an agent read a category index, a single tool's full docs or a
short investigation recipe without loading every tool schema into context.
"""

from __future__ import annotations

from sharkit.tools.registry import ToolRegistry

RESOURCE_PREFIX = "sharkit://"

RECIPES: dict[str, str] = {
    "domain": (
        "# Investigate a domain\n\n"
        "1. `whois_lookup` for registration and nameservers.\n"
        "2. `dns_lookup` for current records; add `propagation=true` to compare resolvers.\n"
        "3. `crtsh` for subdomains from certificate transparency.\n"
        "4. `urlscan_search` and `wayback_check` for past scans and snapshots.\n"
        "5. `phish_check` and `urlhaus_check` when the domain looks abusive.\n"
    ),
    "dependencies": (
        "# Audit dependencies\n\n"
        "1. Read your lockfile and collect package name + version.\n"
        "2. `osv_check` with `target=<name>`, `version=<version>` and the right `ecosystem`.\n"
        "3. For an advisory id, `osv_check` accepts `target=CVE-YYYY-NNNN` directly.\n"
        "4. `cve_search` adds EPSS, CISA KEV and GitHub Advisories enrichment.\n"
    ),
    "email": (
        "# Investigate an email\n\n"
        "1. `email_validate` for syntax, disposable/role flags and MX.\n"
        "2. `email_security` for SPF/DKIM/DMARC and related records.\n"
        "3. `email_headers` (offline) for Received hops, originating IPs and spoofing signals.\n"
        "4. `leak_check`, `holehe` or `xposed_or_not` for exposure checks.\n"
    ),
    "ip": (
        "# Investigate an IP\n\n"
        "1. `ip_info` or `ip_geolocate` for location and network owner.\n"
        "2. `bgpv6` and `robtex` for ASN, prefix and passive DNS.\n"
        "3. `shodan_internetdb` and `greynoise_check` for exposed ports and scanning activity.\n"
        "4. `reverse_ip` and `ip_ptr` for hostnames and forward-confirmed rDNS.\n"
    ),
    "username": (
        "# Investigate a username\n\n"
        "1. `username_check` for a broad, no-install pass over 600+ sites.\n"
        "2. `sherlock`, `maigret` or `social_analyzer` for deeper checks (install on demand).\n"
        "3. `socid_extractor` to read data from a profile you already found.\n"
        "4. `find_tools(query=\"social\")` to discover related tools.\n"
    ),
}


META_DOCUMENTATION = {
    "find_tools": (
        "# find_tools\n\n"
        "Search the catalog by keyword, category or tag. Empty `query` lists the catalog.\n"
        "Use `category` (e.g. `osint.recon.network`) and `limit` to narrow results.\n"
    ),
    "tool_help": (
        "# tool_help\n\n"
        "Return full metadata, options, defaults, tags and examples for one tool.\n"
        "Pass an MCP name, a full path or a short tool name.\n"
    ),
}


def categories_document(
    registry: ToolRegistry, paths_by_name: dict[str, str]
) -> str:
    """Group visible tools by their top-level category."""
    groups: dict[str, list[str]] = {}
    for name, path in sorted(paths_by_name.items()):
        tool_class = registry.get_tool(path)
        if tool_class is None:
            continue
        meta = tool_class.metadata
        top = meta.category.split(".")[0] if meta.category else "other"
        groups.setdefault(top, []).append(f"- `{name}` — {meta.description}")
    groups["framework"] = sorted(META_DOCUMENTATION)

    lines = ["# sharkit tool categories", ""]
    for top in sorted(groups):
        lines.append(f"## {top} ({len(groups[top])})")
        lines.extend(groups[top])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def tool_document(
    name: str, registry: ToolRegistry, paths_by_name: dict[str, str]
) -> str | None:
    """Full documentation for one visible tool (or a meta tool)."""
    if name in META_DOCUMENTATION:
        return META_DOCUMENTATION[name]

    path = paths_by_name.get(name)
    if path is None:
        return None
    tool_class = registry.get_tool(path)
    if tool_class is None:
        return None

    meta = tool_class.metadata
    lines = [
        f"# {name}",
        "",
        meta.description,
        "",
        f"- Path: `{path}`",
        f"- Category: {meta.category}",
        f"- Safety: {meta.safety}",
    ]
    if meta.tags:
        lines.append(f"- Tags: {', '.join(meta.tags)}")
    if meta.install is not None:
        lines.append("- Installable: yes (`tool_install --action install --name <tool>`)")
    lines.append("")

    options = tool_class().get_options()
    if options:
        lines.append("## Options")
        lines.append("")
        for opt in options.values():
            detail = f"`{opt.name}`"
            if opt.required:
                detail += " (required)"
            if opt.default is not None:
                detail += f" (default: {opt.default})"
            if opt.choices:
                detail += f" (choices: {', '.join(opt.choices)})"
            lines.append(f"- {detail}: {opt.description}")
        lines.append("")
    else:
        lines.append("## Options\n\nThis tool takes no options.\n")

    if meta.examples:
        lines.append("## Examples")
        lines.append("")
        lines.extend(f"- `{example}`" for example in meta.examples)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def recipe_document(key: str) -> str | None:
    return RECIPES.get(key)


def resource_document(
    uri: str, registry: ToolRegistry, paths_by_name: dict[str, str]
) -> str | None:
    """Resolve a ``sharkit://`` URI to its text, or None when unknown."""
    if uri == f"{RESOURCE_PREFIX}categories":
        return categories_document(registry, paths_by_name)
    if uri.startswith(f"{RESOURCE_PREFIX}recipes/"):
        return recipe_document(uri.split("/", 3)[-1])
    if uri.startswith(f"{RESOURCE_PREFIX}tools/"):
        return tool_document(uri.split("/", 3)[-1], registry, paths_by_name)
    return None
