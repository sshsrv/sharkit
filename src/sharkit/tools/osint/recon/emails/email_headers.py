from __future__ import annotations

import re
from email import policy
from email.message import Message
from email.parser import BytesParser
from pathlib import Path

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MAX_INPUT_BYTES = 5_000_000
IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]")
RESULTS_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", re.IGNORECASE)
RECEIVED_BY_RE = re.compile(r"\bby\s+([\w.-]+)")
RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([^\s(;]+)")
DATE_RE = re.compile(r";\s*(.+)$")

ORIGINATING_HEADERS = (
    "X-Originating-IP",
    "X-Client-IP",
    "X-Remote-IP",
    "X-Sender-IP",
    "X-Forwarded-For",
    "X-Real-IP",
)


def _addr(value: str | None) -> str:
    """Lowercase bare address from a From/Return-Path style header."""
    if not value:
        return ""
    match = re.search(r"<([^>]+)>", value)
    if match:
        return match.group(1).strip().lower()
    return value.strip().strip('"').lower()


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1] if "@" in address else ""


def parse_email(raw: bytes) -> dict[str, object]:
    """Parse an .eml blob and pull out routing, auth and spoofing signals."""
    msg: Message = BytesParser(policy=policy.default).parsebytes(raw)

    received = [str(h) for h in msg.get_all("Received") or []]
    hops: list[dict[str, str]] = []
    received_ips: list[str] = []
    for header in reversed(received):
        hop: dict[str, str] = {"raw": header}
        ip_match = IP_RE.search(header)
        if ip_match:
            hop["ip"] = ip_match.group(1)
            if ip_match.group(1) not in received_ips:
                received_ips.append(ip_match.group(1))
        by_match = RECEIVED_BY_RE.search(header)
        if by_match:
            hop["by"] = by_match.group(1)
        from_match = RECEIVED_FROM_RE.search(header)
        if from_match:
            hop["from"] = from_match.group(1)
        date_match = DATE_RE.search(header)
        if date_match:
            hop["date"] = date_match.group(1).strip()
        hops.append(hop)

    originating: list[str] = []
    for name in ORIGINATING_HEADERS:
        for value in msg.get_all(name) or []:
            for ip in re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", str(value)):
                if ip not in originating:
                    originating.append(ip)

    auth_results = [
        (mechanism.lower(), state.lower())
        for header in msg.get_all("Authentication-Results") or []
        for mechanism, state in RESULTS_RE.findall(str(header))
    ]
    spf_states = [s for m, s in auth_results if m == "spf"]
    dkim_states = [s for m, s in auth_results if m == "dkim"]
    dmarc_states = [s for m, s in auth_results if m == "dmarc"]

    dkim_header = str(msg.get("DKIM-Signature") or "")
    dkim_domain = ""
    dkim_selector = ""
    if dkim_header:
        d_match = re.search(r"\bd=([^;\s]+)", dkim_header)
        s_match = re.search(r"\bs=([^;\s]+)", dkim_header)
        dkim_domain = (d_match.group(1) if d_match else "").lower()
        dkim_selector = s_match.group(1) if s_match else ""

    from_value = str(msg.get("From") or "")
    from_address = _addr(from_value)
    return_path = _addr(str(msg.get("Return-Path") or ""))
    sender_address = _addr(str(msg.get("Sender") or ""))

    display_emails = re.findall(
        r"[\w.+-]+@[\w-]+\.[\w.-]+", from_value.replace("<", " ").replace(">", " ")
    )
    display_mismatch = bool(
        display_emails
        and from_address
        and any(e.lower() != from_address for e in display_emails)
    )

    flags: list[str] = []
    if spf_states and "fail" in spf_states:
        flags.append("SPF failed (authentically sending server is not allowed for this domain)")
    if dkim_states and "fail" in dkim_states:
        flags.append("DKIM failed (signature does not validate)")
    if dmarc_states and "fail" in dmarc_states:
        flags.append("DMARC failed (domain policy rejects this message)")
    if return_path and from_address and _domain(return_path) != _domain(from_address):
        flags.append(
            "From domain differs from Return-Path (mailing list, forwarding "
            "or spoofing — check the Received chain)"
        )
    if sender_address and from_address and sender_address != from_address:
        flags.append("Sender header differs from From (possible relay or impersonation)")
    if display_mismatch:
        flags.append(
            "Display name contains an address different from the From address "
            "(classic spoofing pattern)"
        )

    return {
        "from": from_value,
        "from_address": from_address,
        "return_path": return_path,
        "sender": sender_address,
        "reply_to": str(msg.get("Reply-To") or ""),
        "to": str(msg.get("To") or ""),
        "subject": str(msg.get("Subject") or ""),
        "date": str(msg.get("Date") or ""),
        "message_id": str(msg.get("Message-ID") or ""),
        "client": str(msg.get("User-Agent") or msg.get("X-Mailer") or ""),
        "delivered_to": str(msg.get("Delivered-To") or ""),
        "hops": hops,
        "originating_ips": originating,
        "received_ips": received_ips,
        "spf": spf_states[-1] if spf_states else "",
        "dkim": dkim_states[-1] if dkim_states else "",
        "dmarc": dmarc_states[-1] if dmarc_states else "",
        "dkim_domain": dkim_domain,
        "dkim_selector": dkim_selector,
        "has_dkim": bool(dkim_header),
        "has_spf_header": bool(msg.get("Received-SPF")),
        "flags": flags,
    }


class EmailHeadersTool(Tool):
    metadata = ToolMetadata(
        name="email_headers",
        description=(
            "Analyze .eml headers offline"
        ),
        category="osint.recon.emails",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#9B59B6",
        examples=["sharkit run email_headers --file /tmp/headers.eml"],
        tags=["email", "headers", "spf", "dkim"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "file": OptionDefinition(
                name="file",
                description="Path to the .eml file to analyse (mutually exclusive with --text)",
                required=False,
            ),
            "text": OptionDefinition(
                name="text",
                description="Raw message/headers pasted as text (mutually exclusive with --file)",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        file = (context.options.get("file") or "").strip()
        text = context.options.get("text") or ""

        if file and text:
            return Result(
                success=False,
                error="Provide either --file or --text, not both.",
            )
        if not file and not text:
            return Result(
                success=False,
                error="Option 'file' or 'text' is required.",
            )

        if file:
            path = Path(file).expanduser()
            if not path.is_file():
                return Result(success=False, error=f"File not found: {path}")
            try:
                raw = path.read_bytes()[: MAX_INPUT_BYTES + 1]
            except OSError as exc:
                return Result(success=False, error=f"Cannot read {path}: {exc}")
            if len(raw) > MAX_INPUT_BYTES:
                return Result(
                    success=False,
                    error=f"File too large (limit {MAX_INPUT_BYTES} bytes).",
                )
        else:
            raw = text.encode("utf-8", errors="replace")

        try:
            data = parse_email(raw)
        except Exception as exc:
            return Result(success=False, error=f"Cannot parse message: {exc}")

        hops = data["hops"]
        flags = data["flags"]
        assert isinstance(hops, list)
        assert isinstance(flags, list)

        lines: list[str] = []
        lines.append(f"From:         {data['from'] or '(none)'}")
        if data["reply_to"]:
            lines.append(f"Reply-To:     {data['reply_to']}")
        if data["sender"]:
            lines.append(f"Sender:       {data['sender']}")
        lines.append(f"Return-Path:  {data['return_path'] or '(none)'}")
        if data["delivered_to"]:
            lines.append(f"Delivered-To: {data['delivered_to']}")
        lines.append(f"To:           {data['to'] or '(none)'}")
        if data["subject"]:
            lines.append(f"Subject:      {data['subject']}")
        if data["date"]:
            lines.append(f"Date:         {data['date']}")
        if data["message_id"]:
            lines.append(f"Message-ID:   {data['message_id']}")
        if data["client"]:
            lines.append(f"Client:       {data['client']}")

        lines.append("")
        lines.append("Authentication:")
        lines.append(f"  SPF:  {data['spf'] or 'no result'}")
        if data["dkim"]:
            dkim_text = str(data["dkim"])
        elif data["has_dkim"]:
            dkim_text = "signature present, no verdict"
        else:
            dkim_text = "no signature"
        if data["dkim_domain"]:
            dkim_text += f" (d={data['dkim_domain']}"
            dkim_text += f", s={data['dkim_selector']})" if data["dkim_selector"] else ")"
        lines.append(f"  DKIM: {dkim_text}")
        dmarc_text = str(data["dmarc"]) if data["dmarc"] else "no result"
        lines.append(f"  DMARC: {dmarc_text}")

        originating = data["originating_ips"]
        received_ips = data["received_ips"]
        assert isinstance(originating, list)
        assert isinstance(received_ips, list)
        if originating:
            lines.append("")
            lines.append(f"Originating IPs: {', '.join(originating)}")
        elif received_ips:
            lines.append("")
            lines.append(
                f"IPs seen in Received chain (no X-Originating-IP): "
                f"{', '.join(received_ips)}"
            )

        lines.append("")
        lines.append(f"Received chain ({len(hops)} hops, oldest first):")
        if not hops:
            lines.append("  (no Received headers)")
        for index, hop in enumerate(hops, 1):
            parts = []
            if hop.get("from"):
                parts.append(f"from {hop['from']}")
            if hop.get("by"):
                parts.append(f"by {hop['by']}")
            if hop.get("ip"):
                parts.append(f"[{hop['ip']}]")
            if not parts:
                parts.append(hop.get("raw", "")[:70])
            date = f" — {hop['date']}" if hop.get("date") else ""
            lines.append(f"  {index}. {' '.join(parts)}{date}")

        lines.append("")
        if flags:
            lines.append("Spoofing signals:")
            lines.extend(f"  ! {flag}" for flag in flags)
        else:
            lines.append("Spoofing signals: none detected from these headers.")
        lines.append(
            "Note: headers are attacker-controlled except the Received chain "
            "added by receiving servers; heuristics are not proof."
        )

        auth_results = {
            "spf": str(data["spf"]),
            "dkim": str(data["dkim"]),
            "dmarc": str(data["dmarc"]),
        }
        items: list[dict[str, object]] = []
        for index, hop in enumerate(hops, 1):
            items.append(
                {
                    "index": index,
                    "ip": str(hop.get("ip", "")),
                    "from": str(hop.get("from", "")),
                    "to": str(hop.get("by", "")),
                    "date": str(hop.get("date", "")),
                    "auth_results": auth_results,
                }
            )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "from": data["from_address"],
                "return_path": data["return_path"],
                "spf": data["spf"],
                "dkim": data["dkim"],
                "dmarc": data["dmarc"],
                "originating_ips": originating,
                "hops": len(hops),
                "flags": flags,
                "items": items,
                "count": len(items),
            },
        )
