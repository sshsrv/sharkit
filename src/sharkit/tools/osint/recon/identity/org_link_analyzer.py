"""Analyse weak and explicit links between a GitHub person and an org."""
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
PYPI_URL = "https://pypi.org/pypi/{package}/json"
USERNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
PACKAGE_RE = re.compile(r"[a-z][a-z0-9._-]{2,39}\Z")
REPO_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.IGNORECASE)
NON_PACKAGES = {"dotfiles", "config", "configs", "profile", "home", "website"}
RATE_MESSAGE = (
    "GitHub keyless API rate limit reached (403/429; 60 requests/hour without "
    "a token); try again later."
)
MAX_REPOS = 10
MAX_ARTIFACTS = 2


@dataclass(frozen=True)
class Fetch:
    response: Response | None
    error: str | None = None
    rate_limited: bool = False


@dataclass(frozen=True)
class Relationship:
    kind: str
    confidence: str
    evidence: str
    source: str

    def as_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "source": self.source,
        }


class OrgLinkAnalyzerTool(Tool):
    metadata = ToolMetadata(
        name="org_link_analyzer",
        description="Label GitHub person-to-org links",
        category="osint.recon.identity",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#8E44AD",
        examples=[
            "sharkit run org_link_analyzer --username octocat --org github",
        ],
        tags=["github", "organization", "identity", "relationships"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="Personal GitHub handle to analyse",
                required=True,
            ),
            "org": OptionDefinition(
                name="org",
                description="Company/org handle from the profile (without '@')",
                required=False,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    @staticmethod
    def _get(
        client: HttpClient, limiter: Limiter, url: str, remaining: list[int]
    ) -> Fetch:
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
    def _json_list(fetch: Fetch) -> list[dict[str, Any]]:
        if fetch.response is None:
            return []
        try:
            payload: Any = json.loads(fetch.response.content)
        except (ValueError, UnicodeDecodeError):
            return []
        if not isinstance(payload, list):
            return []
        return [item for item in payload if isinstance(item, dict)]

    @staticmethod
    def _json_dict(fetch: Fetch) -> dict[str, Any]:
        if fetch.response is None:
            return {}
        try:
            payload: Any = json.loads(fetch.response.content)
        except (ValueError, UnicodeDecodeError):
            return {}
        return payload if isinstance(payload, dict) else {}

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip().lstrip("@")
        if not USERNAME_RE.fullmatch(username):
            return Result(
                success=False,
                error="Option 'username' must be a valid GitHub username.",
            )
        org = (context.options.get("org") or "").strip().lstrip("@")
        if org and not USERNAME_RE.fullmatch(org):
            return Result(
                success=False,
                error="Option 'org' must be a valid GitHub handle.",
            )

        limiter = Limiter(
            config_dir=context.config_dir, service="github_api", min_interval=1.0
        )
        remaining = [2 + 2 * MAX_REPOS]
        relationships: list[Relationship] = []
        notes: list[str] = []
        user_q = quote(username, safe="")
        user_url = f"{GITHUB_API}/users/{user_q}"
        org_type = ""

        with HttpClient(headers=GITHUB_HEADERS) as client:
            profile_fetch = self._get(client, limiter, user_url, remaining)
            if profile_fetch.rate_limited:
                return Result(success=False, error=RATE_MESSAGE)
            if profile_fetch.error or profile_fetch.response is None:
                return Result(
                    success=False,
                    error=(
                        "GitHub profile lookup failed: "
                        f"{profile_fetch.error or 'no data'}"
                    ),
                )
            profile = self._json_dict(profile_fetch)
            company = str(profile.get("company") or "").strip()
            if not org and company:
                candidate = company.lstrip("@").split()[0]
                if USERNAME_RE.fullmatch(candidate):
                    org = candidate

            org_profile: dict[str, Any] = {}
            if org:
                org_q = quote(org, safe="")
                org_fetch = self._get(
                    client, limiter, f"{GITHUB_API}/users/{org_q}", remaining
                )
                if org_fetch.rate_limited:
                    return Result(success=False, error=RATE_MESSAGE)
                if org_fetch.error:
                    notes.append(f"org profile: {org_fetch.error}")
                else:
                    org_profile = self._json_dict(org_fetch)
                    org_type = str(org_profile.get("type") or "")
                    if not org_profile.get("login"):
                        notes.append(f"GitHub handle @{org} was not found")

            if org and company.lstrip("@").lower() == org.lower():
                relationships.append(
                    Relationship(
                        kind="declared",
                        confidence="high (self-declared)",
                        evidence=f"profile.company = {company!r} matches @{org}",
                        source=user_url,
                    )
                )

            org_repos: list[dict[str, Any]] = []
            if org:
                org_q = quote(org, safe="")
                if org_type.lower() == "organization":
                    org_repos_url = (
                        f"{GITHUB_API}/orgs/{org_q}/repos?per_page={MAX_REPOS}&sort=updated"
                    )
                else:
                    org_repos_url = (
                        f"{GITHUB_API}/users/{org_q}/repos?per_page={MAX_REPOS}&sort=updated"
                    )
                org_repos_fetch = self._get(client, limiter, org_repos_url, remaining)
                if org_repos_fetch.rate_limited:
                    return Result(success=False, error=RATE_MESSAGE)
                if org_repos_fetch.error:
                    notes.append(f"org repos: {org_repos_fetch.error}")
                else:
                    org_repos = self._json_list(org_repos_fetch)

            user_repos_fetch = self._get(
                client,
                limiter,
                f"{GITHUB_API}/users/{user_q}/repos?per_page={MAX_REPOS}&sort=updated",
                remaining,
            )
            if user_repos_fetch.rate_limited:
                return Result(success=False, error=RATE_MESSAGE)
            if user_repos_fetch.error:
                notes.append(f"user repos: {user_repos_fetch.error}")
            user_repos = self._json_list(user_repos_fetch)

            org_names = {
                str(item["name"]).lower()
                for item in org_repos
                if isinstance(item.get("name"), str) and item.get("name")
            }
            strong_repos: set[str] = set()

            # Public artifacts may co-author or publish a project under the org.
            for item in user_repos[:MAX_ARTIFACTS]:
                name = item.get("name")
                if not isinstance(name, str) or not name:
                    continue
                owner_obj = item.get("owner")
                owner = (
                    owner_obj.get("login")
                    if isinstance(owner_obj, dict) and owner_obj.get("login")
                    else username
                )
                branch = item.get("default_branch") or "main"
                readme_url = (
                    f"https://raw.githubusercontent.com/{quote(str(owner), safe='')}/"
                    f"{quote(name, safe='')}/{quote(str(branch), safe='')}/README.md"
                )
                readme = self._get(client, limiter, readme_url, remaining)
                if readme.rate_limited:
                    return Result(success=False, error=RATE_MESSAGE)
                if readme.response is None:
                    continue
                text = readme.response.content.decode("utf-8", "replace")
                for repo_owner, repo_name in REPO_RE.findall(text):
                    if org and repo_owner.lower() == org.lower():
                        if name.lower() in strong_repos:
                            continue
                        relationships.append(
                            Relationship(
                                kind="co-authored/published",
                                confidence="moderate (public artifact)",
                                evidence=(
                                    f"README of user repo {name!r} links to "
                                    f"github.com/{repo_owner}/{repo_name}"
                                ),
                                source=readme_url,
                            )
                        )
                        strong_repos.add(name.lower())
                        break

            # PyPI project metadata can name the org as the source repository.
            candidates = [
                str(item["name"])
                for item in user_repos
                if isinstance(item.get("name"), str)
                and PACKAGE_RE.fullmatch(str(item["name"]))
                and str(item["name"]).lower() not in NON_PACKAGES
            ]
            for package in candidates[:MAX_ARTIFACTS]:
                pypi_url = PYPI_URL.format(package=quote(package, safe=""))
                pypi = self._get(client, limiter, pypi_url, remaining)
                if pypi.rate_limited:
                    notes.append("PyPI rate limit reached; skipped remaining packages")
                    break
                if pypi.error or pypi.response is None:
                    continue
                info = self._json_dict(pypi).get("info")
                if not isinstance(info, dict):
                    continue
                urls: list[str] = []
                home_page = info.get("home_page")
                if isinstance(home_page, str) and home_page:
                    urls.append(home_page)
                project_urls = info.get("project_urls")
                if isinstance(project_urls, dict):
                    urls.extend(str(value) for value in project_urls.values())
                for url in urls:
                    if org and f"github.com/{org.lower()}/" in url.lower():
                        relationships.append(
                            Relationship(
                                kind="co-authored/published",
                                confidence="moderate (public artifact)",
                                evidence=f"PyPI project {package!r} lists {url}",
                                source=pypi_url,
                            )
                        )
                        strong_repos.add(package.lower())
                        break

            # Naming collisions alone are weak signals, never proof of identity.
            for item in user_repos:
                name = item.get("name")
                if not isinstance(name, str) or not name:
                    continue
                lowered = name.lower()
                if lowered in org_names and lowered not in strong_repos:
                    relationships.append(
                        Relationship(
                            kind="inferred",
                            confidence=(
                                "weak (shared naming only — not proof, "
                                "not evidence of the same identity)"
                            ),
                            evidence=(
                                f"user repo {name!r} and an org repo share a name only"
                            ),
                            source=f"https://github.com/{username}/{name}",
                        )
                    )

        lines = [
            f"GitHub identity link analysis for @{username}",
            f"  Organization: {'@' + org if org else '-'}"
            f"  Type: {org_type or '-'}"
            f"  Profile company: {company or '-'}",
            f"  User repos: {len(user_repos)} | Org repos: {len(org_repos)}"
            f" | Relationships: {len(relationships)}",
            "Relationships:",
        ]
        if relationships:
            for rel in relationships:
                lines.append(f"  [{rel.kind}] confidence: {rel.confidence}")
                lines.append(f"    Evidence: {rel.evidence}")
                lines.append(f"    Source: {rel.source}")
        else:
            lines.append("  none found (no declared or artifact-backed link).")
        lines.append(
            "Identity caveat: An organization is not the same identity as a person."
        )
        lines.append(
            "  Shared names, badges or publishing history are context only; "
            "inferred links are weak and are not proof of who controls either account."
        )
        if notes:
            lines.append("Notes:")
            lines.extend(f"  {note}" for note in notes[:5])
        lines.append("Source: GitHub public REST API (keyless 60 requests/hour).")
        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "relationships": [rel.as_dict() for rel in relationships],
                "username": username,
                "org": org,
            },
        )
