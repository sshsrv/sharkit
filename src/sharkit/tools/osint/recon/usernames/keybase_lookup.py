from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

KEYBASE_API = "https://keybase.io/_/api/1.0/user/lookup.json?usernames={username}"


def _clean(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"\s+", " ", value).strip()


class KeybaseLookupTool(Tool):
    metadata = ToolMetadata(
        name="keybase_lookup",
        description="Correlate accounts from a public Keybase profile",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#FF6600",
        examples=["sharkit run keybase_lookup --username octocat"],
        tags=["keybase", "username", "accounts", "correlation"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Keybase username to look up",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip().lstrip("@")
        if not username or not re.fullmatch(r"[A-Za-z0-9_]{2,32}", username):
            return Result(
                success=False,
                error="Keybase username must be 2-32 letters, digits or underscores.",
            )

        url = KEYBASE_API.format(username=quote(username, safe=""))
        try:
            with HttpClient() as client:
                response = client.get(url, timeout=25, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"Keybase lookup failed (HTTP {response.status_code}).",
            )
        try:
            payload = json.loads(response.content)
        except Exception:
            return Result(success=False, error="Failed to parse Keybase response.")

        them = payload.get("them") or [] if isinstance(payload, dict) else []
        user = them[0] if them and isinstance(them[0], dict) else None
        if user is None:
            return Result(success=False, error=f"No Keybase user found: {username}")

        basics = user.get("basics") or {}
        profile = user.get("profile") or {}
        lines = [
            f"Keybase user: {basics.get('username', username)}",
            f"  Full name: {_clean(profile.get('full_name')) or '-'}",
            f"  Location: {_clean(profile.get('location')) or '-'}",
            f"  Bio: {_clean(profile.get('bio')) or '-'}",
        ]
        created = basics.get("ctime")
        if isinstance(created, (int, float)):
            lines.append(
                "  Joined: "
                + datetime.fromtimestamp(created, tz=UTC).strftime("%Y-%m-%d")
            )

        summary = user.get("proofs_summary") or {}
        groups = summary.get("by_presentation_group") or {} if isinstance(summary, dict) else {}
        if isinstance(groups, dict) and groups:
            lines.append(f"  Linked accounts ({len(groups)} services):")
            for service, proofs in sorted(groups.items()):
                if not isinstance(proofs, list):
                    continue
                names = [
                    _clean(proof.get("nametag"))
                    for proof in proofs
                    if isinstance(proof, dict) and proof.get("nametag")
                ]
                if names:
                    lines.append(f"    {service}: {', '.join(names)}")
        else:
            lines.append("  Linked accounts: none")

        crypto = user.get("cryptocurrency_addresses") or {}
        if isinstance(crypto, dict):
            for currency, entries in sorted(crypto.items()):
                if not isinstance(entries, list):
                    continue
                for entry in entries[:3]:
                    address = entry.get("address") if isinstance(entry, dict) else None
                    if address:
                        lines.append(f"  {currency}: {address}")

        keys = user.get("public_keys") or {}
        fingerprint = keys.get("eldest_key_fingerprint") if isinstance(keys, dict) else None
        if fingerprint:
            lines.append(f"  PGP fingerprint: {fingerprint}")
        lines.append("  Source: Keybase public lookup API (no authentication).")
        return Result(success=True, data={"result": "\n".join(lines)})
