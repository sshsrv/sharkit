from __future__ import annotations

import json
import os

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)


class EmailReputationTool(Tool):
    metadata = ToolMetadata(
        name="email_reputation",
        description="Check email reputation via emailrep.io",
        category="osint.recon.emails",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        examples=["sharkit run email_reputation --email user@example.com"],
        tags=["email", "reputation", "risk", "abuse"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "email": OptionDefinition(
                name="email",
                description="Email address to check",
                required=True,
            ),
            "api_key": OptionDefinition(
                name="api_key",
                description=(
                    "emailrep.io key (or EMAILREP_API_KEY env var)"
                ),
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        email = context.options.get("email") or ""
        if not email:
            return Result(success=False, error="Option 'email' is required.")

        api_key = (context.options.get("api_key") or "").strip() or os.environ.get(
            "EMAILREP_API_KEY", ""
        ).strip()
        headers = {"X-EmailRep-Api-Key": api_key} if api_key else None

        url = f"https://emailrep.io/{email}"
        with HttpClient(headers=headers) as client:
            try:
                # 429/401 are handled below with a readable message.
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        if resp.status_code == 429:
            return Result(
                success=False,
                error=(
                    "emailrep.io rate limit reached (429): the keyless tier allows "
                    "about 100 requests per day. Pass --api-key or set "
                    "EMAILREP_API_KEY (free at emailrep.io), or try again later."
                ),
            )
        if resp.status_code in (401, 403):
            return Result(
                success=False,
                error=(
                    f"emailrep.io refused the request (HTTP {resp.status_code}): "
                    "check the API key."
                ),
            )
        if resp.status_code != 200:
            return Result(success=False, error=f"HTTP {resp.status_code} for {url}")

        try:
            data = json.loads(resp.content)
        except json.JSONDecodeError:
            return Result(success=False, error="Invalid JSON response from API.")

        score = data.get("reputation", "unknown")
        suspicious = data.get("suspicious", False)
        details = data.get("details", {})

        lines: list[str] = []
        lines.append(f"Email: {email}")
        lines.append(f"Reputation: {score}")
        lines.append(f"Suspicious: {'Yes' if suspicious else 'No'}")

        if details:
            lines.append("\n--- Details ---")
            details_fields = [
                ("blacklisted", "Blacklisted"),
                ("credentials_leaked", "Credentials Leaked"),
                ("data_breach", "Data Breach"),
                ("domain_reputation", "Domain Reputation"),
                ("deliverable", "Deliverable"),
                ("valid_mx", "Valid MX"),
                ("profiles", "Profiles"),
            ]
            for key, label in details_fields:
                value = details.get(key)
                if value is not None:
                    if isinstance(value, bool):
                        display = "Yes" if value else "No"
                    elif isinstance(value, list):
                        display = ", ".join(value) if value else "None"
                    else:
                        display = str(value)
                    lines.append(f"  {label}: {display}")

        result_text = "\n".join(lines)
        return Result(success=True, data={"result": result_text})
