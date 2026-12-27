"""Collect public email pivots from a GitHub user's commits and READMEs."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from sharkit.network.client import HttpClient, Response
from sharkit.tools._ratelimit import Limiter
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

GITHUB_API = "https://api.github.com"
GITHUB_HEADERS = {"Accept": "application/vnd.github+json"}
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
MAILTO_RE = re.compile(
    r"mailto:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE
)
NOREPLY = "users.noreply.github.com"
USERNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
RATE_MESSAGE = (
    "GitHub keyless API rate limit reached (403/429; 60 requests/hour without "
    "a token); try again later."
)
MAX_REPOS = 20
MAX_COMMITS = 5
EXTRA_REQUESTS = 3


@dataclass(frozen=True)
class Fetch:
    response: Response | None
    error: str | None = None
    rate_limited: bool = False


class GithubCommitEmailsTool(Tool):
    metadata = ToolMetadata(
        name="github_commit_emails",
        description="Find emails in public commits and READMEs",
        category="osint.recon.identity",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#6E5494",
        examples=[
            "sharkit run github_commit_emails --username octocat",
            "sharkit run github_commit_emails --username octocat --domain example.com",
        ],
        tags=["github", "email", "commits", "identity"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Public GitHub username to inspect",
                required=True,
            ),
            "repos": OptionDefinition(
                name="repos",
                description="Maximum public repositories to inspect (1-20)",
                required=False,
                default="10",
            ),
            "domain": OptionDefinition(
                name="domain",
                description="Optional domain whose security.txt may list emails",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    @staticmethod
    def _get(
        client: HttpClient, limiter: Limiter, url: str, remaining: list[int]
    ) -> Fetch:
        """One rate-limited, budgeted GET. A missing file is a normal miss."""
        if remaining[0] <= 0:
            return Fetch(None, "request budget exhausted")
        remaining[0] -= 1
        limiter.wait()
        try:
            response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Fetch(None, f"request failed: {exc}")
        if response.status_code in (403, 429):
            limiter.note_error()
            return Fetch(None, RATE_MESSAGE, rate_limited=True)
        if response.status_code == 404:
            return Fetch(None)
        if response.status_code != 200:
            return Fetch(None, f"HTTP {response.status_code}")
        return Fetch(response)

    @staticmethod
    def _add(
        emails: dict[str, str], sources: dict[str, list[str]], source: str, raw: str
    ) -> None:
        email = raw.strip().strip(".,;:<>()[]\"'").lower()
        if not email or email.endswith(NOREPLY) or not EMAIL_RE.fullmatch(email):
            return
        emails.setdefault(email, email)
        found = sources.setdefault(source, [])
        if email not in found:
            found.append(email)

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip().lstrip("@")
        if not USERNAME_RE.fullmatch(username):
            return Result(
                success=False,
                error="Option 'username' must be a valid GitHub username.",
            )
        try:
            repo_limit = int((context.options.get("repos") or "10").strip())
        except ValueError:
            return Result(success=False, error="Option 'repos' must be a number.")
        repo_limit = max(1, min(repo_limit, MAX_REPOS))
        domain = (context.options.get("domain") or "").strip().lower().lstrip(".")
        domain = domain.split("/", 1)[0]
        if domain and (" " in domain or ":" in domain or not domain):
            return Result(success=False, error="Option 'domain' must be a bare domain.")

        limiter = Limiter(
            config_dir=context.config_dir, service="github_api", min_interval=1.0
        )
        remaining = [1 + repo_limit * 2 + EXTRA_REQUESTS]
        emails: dict[str, str] = {}
        sources: dict[str, list[str]] = {}
        notes: list[str] = []
        user = quote(username, safe="")
        listing_url = (
            f"{GITHUB_API}/users/{user}/repos?per_page={repo_limit}&sort=updated"
        )

        with HttpClient(headers=GITHUB_HEADERS) as client:
            listing = self._get(client, limiter, listing_url, remaining)
            if listing.rate_limited:
                return Result(success=False, error=RATE_MESSAGE)
            if listing.error or listing.response is None:
                return Result(
                    success=False,
                    error=f"GitHub repo listing failed: {listing.error or 'no data'}",
                )
            try:
                repos: Any = json.loads(listing.response.content)
            except (ValueError, UnicodeDecodeError):
                return Result(success=False, error="GitHub repo listing was not JSON.")
            if not isinstance(repos, list):
                return Result(success=False, error="Unexpected GitHub repo listing shape.")

            checked = 0
            for repo in repos:
                if checked >= repo_limit or remaining[0] <= 1:
                    break
                if not isinstance(repo, dict) or repo.get("private"):
                    continue
                name = repo.get("name")
                if not isinstance(name, str) or not name:
                    continue
                owner_obj = repo.get("owner")
                owner = (
                    owner_obj.get("login")
                    if isinstance(owner_obj, dict) and owner_obj.get("login")
                    else username
                )
                owner_q = quote(str(owner), safe="")
                name_q = quote(name, safe="")
                repo_url = str(
                    repo.get("html_url") or f"https://github.com/{owner}/{name}"
                )

                commits_url = (
                    f"{GITHUB_API}/repos/{owner_q}/{name_q}/commits?per_page={MAX_COMMITS}"
                )
                commits = self._get(client, limiter, commits_url, remaining)
                if commits.rate_limited:
                    return Result(success=False, error=RATE_MESSAGE)
                if commits.error:
                    notes.append(f"commits for {name}: {commits.error}")
                elif commits.response is not None:
                    try:
                        entries: Any = json.loads(commits.response.content)
                    except (ValueError, UnicodeDecodeError):
                        entries = None
                    if isinstance(entries, list):
                        for entry in entries:
                            if not isinstance(entry, dict):
                                continue
                            commit = entry.get("commit")
                            if not isinstance(commit, dict):
                                continue
                            for role in ("author", "committer"):
                                who = commit.get(role)
                                if isinstance(who, dict) and who.get("email"):
                                    self._add(
                                        emails, sources, repo_url, str(who["email"])
                                    )

                branch = repo.get("default_branch") or "main"
                readme_url = (
                    f"https://raw.githubusercontent.com/{owner_q}/{name_q}/"
                    f"{quote(str(branch), safe='')}/README.md"
                )
                readme = self._get(client, limiter, readme_url, remaining)
                if readme.rate_limited:
                    return Result(success=False, error=RATE_MESSAGE)
                if readme.error:
                    notes.append(f"README for {name}: {readme.error}")
                elif readme.response is not None:
                    text = readme.response.content.decode("utf-8", "replace")
                    for email in EMAIL_RE.findall(text):
                        self._add(emails, sources, repo_url, email)
                checked += 1

            if domain and remaining[0] > 0:
                for host in (domain, f"www.{domain}"):
                    url = f"https://{host}/.well-known/security.txt"
                    result = self._get(client, limiter, url, remaining)
                    if result.error:
                        notes.append(f"security.txt at {host}: {result.error}")
                    elif result.response is not None:
                        text = result.response.content.decode("utf-8", "replace")
                        for email in MAILTO_RE.findall(text):
                            self._add(emails, sources, url, email)

        email_sources: dict[str, list[str]] = {}
        for source, found in sources.items():
            for email in found:
                email_sources.setdefault(email, []).append(source)

        lines = [
            f"GitHub commit email pivots for @{username}",
            f"  Repositories checked: {checked} | Emails found: {len(emails)}",
        ]
        lines.append("Emails by source:")
        if sources:
            for source in sorted(sources):
                lines.append(f"  {source}: {', '.join(sources[source])}")
        else:
            lines.append("  none found in commits, READMEs or security.txt")
        lines.append("Pivots discovered:")
        if email_sources:
            for email in sorted(email_sources):
                lines.append(f"  {email} -> {', '.join(email_sources[email])}")
        else:
            lines.append("  none")
        if notes:
            lines.append("Notes:")
            lines.extend(f"  {note}" for note in notes[:5])
        lines.append("Source: GitHub public REST API (keyless 60 requests/hour).")
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "emails": sorted(emails),
                "sources": sources,
                "email_sources": email_sources,
                "repos_checked": checked,
            },
        )
