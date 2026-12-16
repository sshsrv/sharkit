from __future__ import annotations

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
    parse_bool,
)

DOH_GOOGLE = "https://dns.google/resolve"

# Practical subset of RFC 5322: dot-atom local part, no quoted strings.
ATEXT = r"A-Za-z0-9!#$%&'*+/=?^_`{|}~-"
LOCAL_RE = re.compile(rf"^[{ATEXT}]+(?:\.[{ATEXT}]+)*$")
LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")

# Throwaway-mail services: useful signal, never a proof of anything.
DISPOSABLE_DOMAINS = frozenset(
    {
        "0-mail.com",
        "10minutemail.com",
        "1secmail.com",
        "dispostable.com",
        "emailondeck.com",
        "fakeinbox.com",
        "guerrillamail.com",
        "guerrillamail.info",
        "mail-drop.cc",
        "maildrop.cc",
        "mailinator.com",
        "moakt.com",
        "minuteinbox.com",
        "mytemp.email",
        "sharklasers.com",
        "spam4.me",
        "temp-mail.io",
        "temp-mail.org",
        "tempmail.com",
        "tempmailo.com",
        "throwaway.email",
        "trash-mail.com",
        "trashmail.com",
        "tutye.com",
        "yopmail.com",
        "yopmail.fr",
    }
)

# Mailing lists / machine accounts instead of a person.
ROLE_ACCOUNTS = frozenset(
    {
        "abuse",
        "admin",
        "administrator",
        "billing",
        "contact",
        "help",
        "hostmaster",
        "info",
        "invoices",
        "jobs",
        "mail",
        "marketing",
        "noc",
        "no-reply",
        "noreply",
        "office",
        "postmaster",
        "sales",
        "security",
        "support",
        "team",
        "webmaster",
    }
)

# Well known consumer mail providers (bundled subset, offline).
PROVIDERS = {
    "gmail.com": "Google Gmail",
    "googlemail.com": "Google Gmail",
    "outlook.com": "Microsoft Outlook",
    "hotmail.com": "Microsoft Hotmail",
    "hotmail.es": "Microsoft Hotmail",
    "live.com": "Microsoft Live",
    "msn.com": "Microsoft MSN",
    "yahoo.com": "Yahoo",
    "yahoo.es": "Yahoo",
    "yahoo.co.uk": "Yahoo",
    "icloud.com": "Apple iCloud",
    "me.com": "Apple iCloud",
    "mac.com": "Apple iCloud",
    "proton.me": "Proton",
    "protonmail.com": "Proton",
    "gmx.com": "GMX",
    "gmx.net": "GMX",
    "mail.com": "Mail.com",
    "aol.com": "AOL",
    "yandex.com": "Yandex",
    "yandex.ru": "Yandex",
    "zoho.com": "Zoho",
    "mail.ru": "Mail.ru",
    "qq.com": "Tencent QQ",
    "terra.com.br": "Terra",
    "telefonica.net": "Telefónica (Spain)",
    "orange.es": "Orange (Spain)",
}

NOTE_SYNTAX = "Syntax and shape check only: existence of the mailbox is never verified."


def check_syntax(address: str) -> tuple[str | None, str | None, str | None]:
    """Return ``(local, domain, error)``; ``error`` is None when the shape is ok."""
    if address.count("@") != 1:
        return None, None, "an address needs exactly one '@'"
    local, domain = address.rsplit("@", 1)
    if not local:
        return None, domain, "the local part is empty"
    if len(local.encode()) > 64:
        return local, domain, "the local part is longer than 64 characters"
    if not LOCAL_RE.fullmatch(local):
        return local, domain, (
            "the local part has characters outside the allowed set, or a "
            "leading/trailing/double dot"
        )
    if not domain:
        return local, domain, "the domain is empty"
    if len(domain) > 253:
        return local, domain, "the domain is longer than 253 characters"
    labels = domain.split(".")
    if len(labels) < 2:
        return local, domain, "the domain needs at least two labels (name.tld)"
    for label in labels:
        if not label:
            return local, domain, "the domain has an empty label (double dot)"
        if len(label) > 63:
            return local, domain, f"label {label!r} is longer than 63 characters"
        if not LABEL_RE.fullmatch(label):
            return local, domain, f"label {label!r} is not a valid DNS label"
    tld = labels[-1]
    if len(tld) < 2 or not tld.isalpha():
        return local, domain, f"top-level domain {tld!r} is not plausible"
    return local, domain, None


def query_mx(client: HttpClient, domain: str) -> tuple[int, list[str]]:
    """MX exchanges for ``domain`` through Google DNS-over-HTTPS."""
    url = f"{DOH_GOOGLE}?name={quote(domain, safe='.')}&type=MX"
    resp = client.get(url, timeout=30)
    data: dict[str, Any] = json.loads(resp.content)
    status = int(data.get("Status", 0))
    exchanges: list[tuple[int, str]] = []
    for answer in data.get("Answer") or []:
        if answer.get("type") != 15:
            continue
        parts = str(answer.get("data", "")).split(None, 1)
        priority = int(parts[0]) if parts and parts[0].isdigit() else 0
        host = parts[1].rstrip(".") if len(parts) > 1 else ""
        if host:
            exchanges.append((priority, host))
    exchanges.sort()
    return status, [host for _, host in exchanges]


class EmailValidateTool(Tool):
    metadata = ToolMetadata(
        name="email_validate",
        description="Validate email syntax and MX",
        category="osint.recon.emails",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=["sharkit run email_validate --email user@example.com"],
        tags=["email", "validation", "syntax", "deliverability"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "email": OptionDefinition(
                name="email",
                description="Email address to validate",
                required=True,
            ),
            "mx": OptionDefinition(
                name="mx",
                description="Look up the MX records of the domain (needs network)",
                required=False,
                default="true",
                type="bool",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw = (context.options.get("email") or "").strip()
        if not raw:
            return Result(success=False, error="Option 'email' is required.")
        if len(raw) > 320:
            return Result(success=False, error="The address is longer than 320 characters.")

        address = raw.lower()
        local, domain, error = check_syntax(address)

        lines = [f"Email:      {raw}"]
        if error is not None:
            lines.append(f"Syntax:     invalid ({error})")
            lines.append("Valid:      no")
            lines.append(NOTE_SYNTAX)
            return Result(
                success=True,
                data={"result": "\n".join(lines), "valid": False, "email": address},
            )

        assert local is not None and domain is not None
        labels = domain.split(".")
        provider = PROVIDERS.get(domain, "")
        provider = provider or PROVIDERS.get(".".join(labels[-2:]), "")
        disposable = domain in DISPOSABLE_DOMAINS or "." + domain in DISPOSABLE_DOMAINS
        role = local in ROLE_ACCOUNTS or local.split(".")[0] in ROLE_ACCOUNTS
        free = bool(provider)

        lines = [
            "Syntax:     valid",
            f"Local part: {local} ({len(local)} chars)",
            f"Domain:     {domain} ({len(domain)} chars, {len(labels)} labels)",
            f"Provider:   {provider or 'not in the bundled list'}"
            + (" (consumer mail)" if free else ""),
            f"Role:       {'yes - mailbox for a function, not a person' if role else 'no'}",
            f"Disposable: {'yes - throwaway service' if disposable else 'no'}",
        ]

        mx_hosts: list[str] = []
        mx_error = ""
        if parse_bool(context.options.get("mx")):
            try:
                with HttpClient() as client:
                    status, mx_hosts = query_mx(client, domain)
                if status == 3:
                    lines.append("MX:         none - the domain does not exist (NXDOMAIN)")
                elif mx_hosts:
                    lines.append(f"MX:         {len(mx_hosts)} exchange(s), best first")
                    for host in mx_hosts:
                        lines.append(f"              {host}")
                else:
                    lines.append("MX:         none published (mail may use an implicit A record)")
            except Exception as exc:
                mx_error = str(exc)
                lines.append(f"MX:         lookup failed ({mx_error})")
        else:
            lines.append("MX:         skipped (mx disabled)")

        # A disposable or role address is still syntactically valid; only the
        # shape decides `valid`.
        lines.append("Valid:      yes")
        lines.append(NOTE_SYNTAX)

        data: dict[str, object] = {
            "result": "\n".join(lines),
            "valid": True,
            "email": address,
            "local": local,
            "domain": domain,
            "provider": provider,
            "role": role,
            "disposable": disposable,
            "mx": mx_hosts,
        }
        if mx_error:
            data["mx_error"] = mx_error
        return Result(success=True, data=data)
