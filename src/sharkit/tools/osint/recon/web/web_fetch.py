from __future__ import annotations

import json
import re
from html import unescape
from typing import Any
from urllib.parse import urljoin, urlparse

from sharkit.network.client import HttpClient
from sharkit.tools._ratelimit import Limiter
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

MAX_PAGES = 8
MAX_LINES = 120
MAX_CHARS = 8000
CHALLENGE_MARKERS = (
    "please wait a moment",
    "verifying you are human",
    "just a moment",
    "challenge-platform",
    "cf-chl-",
    "cf-browser-verification",
    "enable javascript and cookies to continue",
    "guns.lol",
    "pow challenge",
    "proof of work",
    "checking your browser before accessing",
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#>]+)""", re.IGNORECASE)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
META_RE = re.compile(
    r"<meta\s+[^>]*(?:name|property)\s*=\s*[\"']([^\"']+)[\"'][^>]*content\s*=\s*[\"']([^\"']*)[\"'][^>]*>",
    re.IGNORECASE | re.DOTALL,
)
META_RE_REV = re.compile(
    r"<meta\s+[^>]*content\s*=\s*[\"']([^\"']*)[\"'][^>]*(?:name|property)\s*=\s*[\"']([^\"']+)[\"'][^>]*>",
    re.IGNORECASE | re.DOTALL,
)
CANONICAL_RE = re.compile(
    r"<link\s+[^>]*rel\s*=\s*[\"']canonical[\"'][^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>",
    re.IGNORECASE,
)
CANONICAL_RE_REV = re.compile(
    r"<link\s+[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*rel\s*=\s*[\"']canonical[\"'][^>]*>",
    re.IGNORECASE,
)


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not url:
        return url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _same_host(url: str, host: str) -> bool:
    try:
        return urlparse(url).netloc.lower() == host.lower()
    except Exception:
        return False


def _is_html(content_type: str, content: bytes) -> bool:
    lowered = (content_type or "").lower()
    if "html" in lowered or "xhtml" in lowered:
        return True
    head = content[:200].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html") or b"<head" in head


def _detect_challenge(text: str, final_url: str) -> str | None:
    lowered = text.lower()
    url_lowered = final_url.lower()
    for marker in CHALLENGE_MARKERS:
        if marker in lowered or marker in url_lowered:
            return (
                "challenge detected: content not retrievable without a browser "
                f"(marker: {marker})"
            )
    # Heuristic: very short page with JS-only shell.
    if (
        len(text) < 2000
        and "<noscript>" in lowered
        and ("javascript" in lowered or "enable" in lowered)
    ):
        return "challenge detected: content not retrievable without a browser (javascript required)"
    return None


def _extract_title(html: str) -> str:
    match = TITLE_RE.search(html)
    if not match:
        return ""
    return " ".join(unescape(match.group(1)).split())[:300]


def _extract_meta(html: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    for match in META_RE.finditer(html):
        key = unescape(match.group(1)).strip().lower()
        value = " ".join(unescape(match.group(2)).split())
        if key and value and key not in meta:
            meta[key] = value[:300]
    for match in META_RE_REV.finditer(html):
        value = " ".join(unescape(match.group(1)).split())
        key = unescape(match.group(2)).strip().lower()
        if key and value and key not in meta:
            meta[key] = value[:300]
    return meta


def _extract_canonical(html: str, base_url: str) -> str:
    match = CANONICAL_RE.search(html) or CANONICAL_RE_REV.search(html)
    if not match:
        return ""
    return urljoin(base_url, unescape(match.group(1)).strip())


def _extract_emails(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in EMAIL_RE.finditer(text):
        email = match.group(0).strip().strip(").,;>'\"")
        lowered = email.lower()
        if lowered in seen:
            continue
        # skip obvious asset false positives
        if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".css", ".js", ".svg")):
            continue
        seen.add(lowered)
        found.append(email)
    # mailto: links may be encoded lightly
    for m in re.finditer(r"mailto:([^\"'?\s>]+)", text, re.IGNORECASE):
        raw = unescape(m.group(1)).strip()
        if EMAIL_RE.fullmatch(raw):
            lowered = raw.lower()
            if lowered not in seen:
                seen.add(lowered)
                found.append(raw)
    return found


def _extract_links(html: str, base_url: str, host: str) -> tuple[list[str], list[str]]:
    internal: list[str] = []
    well_known: list[str] = []
    seen: set[str] = set()
    seen_wk: set[str] = set()
    for match in HREF_RE.finditer(html):
        href = unescape(match.group(1)).strip()
        if not href or href.startswith(("javascript:", "data:", "#")):
            continue
        absolute = urljoin(base_url, href)
        parsed = urlparse(absolute)
        if parsed.scheme not in ("http", "https"):
            continue
        clean = parsed._replace(fragment="").geturl()
        path = parsed.path or "/"
        if "/.well-known/" in path:
            wk = f"{parsed.scheme}://{parsed.netloc}{path}"
            if wk not in seen_wk:
                seen_wk.add(wk)
                well_known.append(wk)
        if parsed.netloc.lower() == host.lower() and clean not in seen:
            seen.add(clean)
            internal.append(clean)
    return internal, well_known


def _visible_text_excerpt(html: str) -> str:
    text = re.sub(r"(?is)<(script|style|noscript).*?>.*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = unescape(text)
    lines = [" ".join(line.split()) for line in text.splitlines()]
    lines = [line for line in lines if line]
    # cap
    out: list[str] = []
    total = 0
    for line in lines:
        if len(out) >= MAX_LINES:
            break
        if total + len(line) > MAX_CHARS:
            remaining = MAX_CHARS - total
            if remaining > 0:
                out.append(line[:remaining])
            break
        out.append(line)
        total += len(line) + 1
    return "\n".join(out)


class WebFetchTool(Tool):
    metadata = ToolMetadata(
        name="web_fetch",
        description="Fetch a web page and extract signals",
        category="osint.recon.web",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#2980B9",
        examples=[
            "sharkit run web_fetch --url https://example.com",
            "sharkit run web_fetch --url https://example.com --depth 1 --format meta",
        ],
        tags=["web", "fetch", "metadata", "osint"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "url": OptionDefinition(
                name="url",
                description="Target URL to fetch",
                required=True,
            ),
            "depth": OptionDefinition(
                name="depth",
                description="Follow same-host links depth (0 or 1)",
                required=False,
                default="0",
            ),
            "format": OptionDefinition(
                name="format",
                description="Output format: text, json, or meta",
                required=False,
                default="text",
                choices=["text", "json", "meta"],
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        url = _normalize_url(context.options.get("url") or "")
        if not url:
            return Result(success=False, error="Option 'url' is required.")

        raw_depth = (context.options.get("depth") or "0").strip()
        try:
            depth = int(raw_depth)
        except ValueError:
            return Result(success=False, error=f"Invalid depth: {raw_depth!r}")
        if depth not in (0, 1):
            return Result(success=False, error="depth must be 0 or 1.")

        fmt = (context.options.get("format") or "text").strip().lower()
        if fmt not in ("text", "json", "meta"):
            return Result(success=False, error=f"Invalid format: {fmt!r}")

        limiter = Limiter(context.config_dir, "web_fetch", min_interval=0.5, cooldown=10.0)
        host = urlparse(url).netloc.lower()
        queue: list[tuple[str, int]] = [(url, 0)]
        seen: set[str] = set()
        pages: list[dict[str, Any]] = []
        all_emails: list[str] = []
        seen_emails: set[str] = set()
        challenges: list[dict[str, str]] = []

        with HttpClient() as client:
            while queue and len(pages) < MAX_PAGES:
                current_url, current_depth = queue.pop(0)
                if current_url in seen:
                    continue
                seen.add(current_url)
                limiter.wait()
                page = self._fetch_one(client, current_url)
                pages.append(page)

                for email in page.get("emails", []):
                    lowered = email.lower()
                    if lowered not in seen_emails:
                        seen_emails.add(lowered)
                        all_emails.append(email)
                if page.get("challenge"):
                    challenges.append({"url": current_url, "detail": str(page["challenge"])})

                if depth == 1 and current_depth == 0 and not page.get("challenge"):
                    for link in page.get("internal_links", []):
                        if len(seen) + len(queue) >= MAX_PAGES:
                            break
                        if link not in seen and _same_host(link, host):
                            queue.append((link, current_depth + 1))

        # remove internal_links from public page summary (keep structured but bounded)
        public_pages: list[dict[str, Any]] = []
        for page in pages:
            public_pages.append(
                {
                    "url": page["url"],
                    "status": page["status"],
                    "title": page.get("title", ""),
                    "meta": page.get("meta", {}),
                    "emails": page.get("emails", []),
                    "links": page.get("links", [])[:20],
                    "well_known": page.get("well_known", []),
                    "canonical": page.get("canonical", ""),
                    "challenge": page.get("challenge"),
                    "error": page.get("error"),
                    "excerpt": page.get("excerpt", ""),
                }
            )

        result_data: dict[str, Any] = {
            "pages": public_pages,
            "emails": all_emails,
            "challenges": challenges,
        }

        if fmt == "json":
            summary = {
                "target": url,
                "pages_fetched": len(public_pages),
                "emails": all_emails,
                "challenges": challenges,
                "pages": public_pages,
            }
            result_data["result"] = json.dumps(summary, indent=2, ensure_ascii=False)
            return Result(success=True, data=result_data)

        lines: list[str] = []
        lines.append(f"Web fetch: {url}")
        lines.append(f"Pages fetched: {len(public_pages)} (depth={depth}, cap={MAX_PAGES})")
        if challenges:
            lines.append(f"Challenges: {len(challenges)}")
        if all_emails:
            lines.append(f"Emails: {', '.join(all_emails[:20])}")
        lines.append("")

        for page in public_pages:
            lines.append(f"=== {page['url']} ===")
            lines.append(f"Status: {page['status']}")
            if page.get("error"):
                lines.append(f"Error: {page['error']}")
            if page.get("challenge"):
                lines.append(str(page["challenge"]))
                lines.append("")
                continue
            if page.get("title"):
                lines.append(f"Title: {page['title']}")
            if page.get("canonical"):
                lines.append(f"Canonical: {page['canonical']}")
            meta = page.get("meta", {})
            if isinstance(meta, dict) and meta:
                if fmt == "meta":
                    for k, v in list(meta.items())[:20]:
                        lines.append(f"Meta {k}: {v}")
                else:
                    for k in ("description", "og:title", "og:description", "og:image"):
                        if k in meta:
                            lines.append(f"Meta {k}: {meta[k]}")
            if page.get("emails"):
                lines.append(f"Emails: {', '.join(page['emails'][:10])}")
            if page.get("well_known"):
                lines.append("Well-known references:")
                for wk in page["well_known"][:10]:
                    lines.append(f"  - {wk}")
            if fmt != "meta":
                links = page.get("links", [])
                if links:
                    lines.append(f"Links ({len(links)} shown):")
                    for link in links[:10]:
                        lines.append(f"  - {link}")
                excerpt = page.get("excerpt", "")
                if excerpt:
                    lines.append("Excerpt:")
                    for line in str(excerpt).splitlines()[:20]:
                        lines.append(f"  {line}")
            lines.append("")

        result_data["result"] = "\n".join(lines).rstrip()
        return Result(success=True, data=result_data)

    def _fetch_one(self, client: HttpClient, url: str) -> dict[str, Any]:
        page: dict[str, Any] = {
            "url": url,
            "status": None,
            "title": "",
            "canonical": "",
            "meta": {},
            "emails": [],
            "links": [],
            "internal_links": [],
            "well_known": [],
            "challenge": None,
            "error": None,
            "excerpt": "",
        }
        try:
            resp = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            page["error"] = f"request failed: {exc}"
            page["status"] = "error"
            return page

        page["status"] = resp.status_code
        content_type = resp.headers.get("content-type", "")
        body_bytes = resp.content or b""
        # Decode as text best-effort.
        try:
            body_text = body_bytes.decode("utf-8", errors="replace")
        except Exception:
            body_text = ""

        final_url = resp.url or url
        page["url"] = final_url
        host = urlparse(final_url).netloc.lower()

        challenge = _detect_challenge(body_text, final_url)
        if challenge:
            page["challenge"] = challenge
            return page

        if not _is_html(content_type, body_bytes):
            # Still extract emails/links from text-ish content, but don't parse as HTML.
            lower_ct = content_type.lower()
            if "text" in lower_ct or "json" in lower_ct or "xml" in lower_ct:
                page["emails"] = _extract_emails(body_text)
                page["excerpt"] = "\n".join(body_text.splitlines()[:MAX_LINES])[:MAX_CHARS]
            else:
                page["excerpt"] = f"(non-HTML content-type: {content_type or 'unknown'})"
            return page

        title = _extract_title(body_text)
        meta = _extract_meta(body_text)
        canonical = _extract_canonical(body_text, final_url)
        emails = _extract_emails(body_text)
        internal_links, well_known = _extract_links(body_text, final_url, host)
        excerpt = _visible_text_excerpt(body_text)

        page["title"] = title
        page["meta"] = meta
        page["canonical"] = canonical
        page["emails"] = emails
        page["links"] = internal_links[:50]
        page["internal_links"] = internal_links[:50]
        page["well_known"] = well_known[:20]
        page["excerpt"] = excerpt
        return page
