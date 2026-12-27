from __future__ import annotations

import json
import re
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.tools._ratelimit import Limiter
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

DEFAULT_PATHS: tuple[str, ...] = (
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/.well-known/did.json",
    "/.well-known/webfinger?resource=acct@{domain}",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/change-password",
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


def _normalize_domain(raw: str) -> str:
    domain = raw.strip()
    if not domain:
        return domain
    domain = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "", domain)
    domain = domain.split("/", 1)[0]
    domain = domain.split("@")[-1]
    domain = domain.split(":")[0]
    return domain.strip().lower().rstrip(".")


def _plausible(path: str, text: str) -> bool:
    lower = text.lower()
    if path.endswith("security.txt"):
        return "contact:" in lower or "expires:" in lower
    if path.endswith("openid-configuration"):
        try:
            payload = json.loads(text)
        except (ValueError, TypeError):
            return False
        return isinstance(payload, dict) and bool(payload.get("issuer"))
    if path.endswith("robots.txt"):
        return "user-agent" in lower or "sitemap:" in lower
    if path.endswith("sitemap.xml"):
        return "<urlset" in lower or "<sitemapindex" in lower
    if path.endswith("webfinger"):
        lower_path = path.lower()
        return "subject" in lower or "links" in lower or "acct:" in lower_path
    # jwks.json / did.json / change-password / user paths: require non-empty,
    # non-404 body and a plausible content type (handled by caller).
    return bool(text.strip()) and len(text.strip()) > 16


def _extract_emails(text: str, domain: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> None:
        candidate = candidate.strip().strip(".,;>\"'")
        if not EMAIL_RE.fullmatch(candidate):
            return
        lowered = candidate.lower()
        if lowered in seen:
            return
        seen.add(lowered)
        found.append(candidate)

    for match in re.finditer(r"(?im)^\s*Contact\s*:\s*(.+)$", text):
        value = match.group(1).strip()
        if value.lower().startswith("mailto:"):
            add(value[7:].split("?", 1)[0])
        else:
            # Contact line may contain extra text; take first email.
            email = EMAIL_RE.search(value)
            if email:
                add(email.group(0))
    for match in EMAIL_RE.finditer(text):
        add(match.group(0))
    return found


class WellKnownEnumTool(Tool):
    metadata = ToolMetadata(
        name="well_known_enum",
        description="Enumerate well-known web metadata paths",
        category="osint.recon.web",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#16A085",
        examples=[
            "sharkit run well_known_enum --domain example.com",
            "sharkit run well_known_enum --domain example.com --paths /.well-known/foo.txt",
        ],
        tags=["web", "well-known", "security.txt", "enumeration"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "domain": OptionDefinition(
                name="domain",
                description="Domain to enumerate (example.com)",
                required=True,
            ),
            "paths": OptionDefinition(
                name="paths",
                description="Comma-separated extra paths to check",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        domain = _normalize_domain(context.options.get("domain") or "")
        if not domain:
            return Result(success=False, error="Option 'domain' is required.")

        extra = [
            p.strip()
            for p in (context.options.get("paths") or "").split(",")
            if p.strip()
        ]
        paths = [p.format(domain=domain) for p in DEFAULT_PATHS]
        paths.extend(extra)
        # deduplicate preserving order
        seen_paths: set[str] = set()
        unique_paths: list[str] = []
        for path in paths:
            if path not in seen_paths:
                seen_paths.add(path)
                unique_paths.append(path)
        paths = unique_paths

        limiter = Limiter(
            context.config_dir, "well_known", min_interval=0.3, cooldown=10.0
        )
        findings: list[dict[str, Any]] = []
        emails: list[str] = []
        seen_emails: set[str] = set()

        with HttpClient() as client:
            for path in paths:
                outcome = self._check_path(client, limiter, domain, path)
                findings.append(outcome)
                for email in outcome.get("emails", []):
                    lowered = email.lower()
                    if lowered not in seen_emails:
                        seen_emails.add(lowered)
                        emails.append(email)

        found_count = sum(1 for f in findings if f["status"] == "found")
        lines: list[str] = []
        lines.append(f"Well-known enumeration: {domain}")
        lines.append(f"Paths checked: {len(findings)} | found: {found_count}")
        lines.append("")
        for finding in findings:
            status = finding["status"]
            lines.append(f"[{status.upper()}] {finding['url']}")
            if status == "found" and finding.get("excerpt"):
                lines.append(f"  {str(finding['excerpt'])[:200]}")
            if finding.get("emails"):
                lines.append(f"  Emails: {', '.join(finding['emails'][:10])}")
            if status == "error" and finding.get("error"):
                lines.append(f"  Error: {finding['error']}")
        if emails:
            lines.append("")
            lines.append(f"Emails: {', '.join(emails[:20])}")

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "domain": domain,
                "findings": findings,
                "emails": emails,
            },
        )

    def _check_path(
        self,
        client: HttpClient,
        limiter: Limiter,
        domain: str,
        path: str,
    ) -> dict[str, Any]:
        candidates = [
            f"https://{domain}{path}",
            f"https://www.{domain}{path}",
        ]
        last_error: str | None = None
        for index, url in enumerate(candidates):
            limiter.wait()
            try:
                resp = client.get(url, timeout=20, strict=False)
            except Exception as exc:
                last_error = f"request failed: {exc}"
                continue
            status_code = resp.status_code
            retryable = status_code == 404 or status_code >= 500
            if retryable and index == 0:
                last_error = f"HTTP {status_code}"
                continue
            if status_code != 200:
                return {
                    "path": path,
                    "url": url,
                    "status": "error",
                    "http_status": status_code,
                    "excerpt": "",
                    "emails": [],
                    "error": f"HTTP {status_code}",
                }

            content_type = resp.headers.get("content-type", "")
            text = (resp.content or b"").decode("utf-8", errors="replace")
            lowered_ct = content_type.lower()
            # Do not count a 404 soft page (often served with HTTP 200 + text/html).
            if (
                "html" in lowered_ct
                and "<html" in text.lower()
                and not _plausible(path, text)
            ):
                return {
                    "path": path,
                    "url": url,
                    "status": "missing",
                    "http_status": status_code,
                    "excerpt": "",
                    "emails": [],
                    "error": None,
                }
            if not _plausible(path, text):
                return {
                    "path": path,
                    "url": url,
                    "status": "missing",
                    "http_status": status_code,
                    "excerpt": "",
                    "emails": [],
                    "error": None,
                }

            emails = _extract_emails(text, domain)
            excerpt = " ".join(text.split())[:200]
            return {
                "path": path,
                "url": url,
                "status": "found",
                "http_status": status_code,
                "excerpt": excerpt,
                "emails": emails,
                "error": None,
            }

        return {
            "path": path,
            "url": candidates[0],
            "status": "error",
            "http_status": None,
            "excerpt": "",
            "emails": [],
            "error": last_error or "no response",
        }
