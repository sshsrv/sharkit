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

# The API can return hundreds of breaches; keep the report readable.
MAX_SHOWN = 15


class XposedOrNotTool(Tool):
    metadata = ToolMetadata(
        name="xposed_or_not",
        description="Check emails in known data breaches",
        category="osint.recon.leaks",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#9B59B6",
        examples=["sharkit run xposed_or_not --email user@example.com"],
        tags=["breach", "email", "leak", "pwned"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "email": OptionDefinition(
                name="email",
                description="Email address to check",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        email = context.options.get("email") or ""
        if not email:
            return Result(success=False, error="Option 'email' is required.")

        url = f"https://api.xposedornot.com/v1/check-email/{email}?details=true"
        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except json.JSONDecodeError:
            return Result(success=False, error="Invalid JSON response from API.")

        status = data.get("status")
        # The API answers "not_found" for an address it has never seen.
        breaches = data.get("breach_details") or []
        if status == "not_found" or not breaches:
            result_text = f"Email: {email}\nNo breaches found for this email."
            return Result(success=True, data={"result": result_text, "breaches": 0})

        lines: list[str] = []
        lines.append(f"Email: {email}")
        lines.append(f"Breaches found: {len(breaches)}")

        # Biggest leaks first, only the first few: the list can be hundreds long.
        top = sorted(breaches, key=lambda b: b.get("records_exposed") or 0, reverse=True)
        shown = top[:MAX_SHOWN]
        lines.append(f"\n--- Top {len(shown)} by records exposed ---")
        for breach in shown:
            name = breach.get("name") or "Unknown"
            company = breach.get("company") or {}
            company_name = company.get("name") if isinstance(company, dict) else None
            date = breach.get("breach_date") or "Unknown date"
            records = breach.get("records_exposed")
            label = f"{name} ({company_name})" if company_name else name
            if isinstance(records, int):
                records_display = f"{records:,} records"
            else:
                records_display = "unknown records"
            lines.append(f"  [{date}] {label} - {records_display}")
            industry = company.get("industry") if isinstance(company, dict) else None
            if industry:
                lines.append(f"    Industry: {industry}")
        if len(breaches) > len(shown):
            lines.append(f"  ... and {len(breaches) - len(shown)} more")

        result_text = "\n".join(lines)
        return Result(
            success=True,
            data={"result": result_text, "breaches": len(breaches)},
        )
