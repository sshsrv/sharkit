"""Optional policy for the MCP server.

A plain TOML file at ``<config-dir>/policy.toml`` lets an operator hide or
disable tools without editing the package. It is deliberately small:

    [tools]
    deny = ["port_scanner", "tool_install"]
    # allow = ["ip_info", "dns_lookup"]   # when set, only these are exposed
    max_safety = "moderate"               # safe | moderate | dangerous
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

SAFETY_LEVELS = {"safe": 0, "moderate": 1, "dangerous": 2}


@dataclass(frozen=True)
class ToolPolicy:
    denied: frozenset[str] = frozenset()
    allowed: frozenset[str] | None = None
    max_safety: str = "moderate"

    def allows(self, safety: str, *names: str) -> bool:
        keys = {name for name in names if name}
        if self.allowed is not None and not keys & self.allowed:
            return False
        if keys & self.denied:
            return False
        level = SAFETY_LEVELS.get(safety.lower(), 1)
        limit = SAFETY_LEVELS.get(self.max_safety.lower(), 1)
        return level <= limit


def load_policy(config_dir: Path) -> ToolPolicy:
    """Read ``policy.toml`` from ``config_dir`` (missing file = defaults)."""
    path = config_dir / "policy.toml"
    if not path.exists():
        return ToolPolicy()

    data = tomllib.loads(path.read_text(encoding="utf-8"))
    section = data.get("tools") or {}
    if not isinstance(section, dict):
        raise ValueError("policy.toml: [tools] must be a table")

    denied = frozenset(str(name) for name in section.get("deny") or [])
    raw_allowed = section.get("allow")
    allowed = (
        frozenset(str(name) for name in raw_allowed) if raw_allowed is not None else None
    )
    max_safety = str(section.get("max_safety") or "moderate").lower()
    if max_safety not in SAFETY_LEVELS:
        choices = ", ".join(SAFETY_LEVELS)
        raise ValueError(f"policy.toml: max_safety must be one of {choices}")

    return ToolPolicy(denied=denied, allowed=allowed, max_safety=max_safety)
