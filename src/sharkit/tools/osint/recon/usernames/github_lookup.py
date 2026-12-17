from __future__ import annotations

import json
import re
from urllib.parse import quote

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

GITHUB_API = "https://api.github.com/users/{username}"


class GithubLookupTool(Tool):
    metadata = ToolMetadata(
        name="github_lookup",
        description="Look up a public GitHub user profile",
        category="osint.recon.usernames",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#181717",
        examples=["sharkit run github_lookup --username octocat"],
        tags=["github", "username", "profile", "developer"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "username": OptionDefinition(
                name="username",
                description="GitHub username to look up",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        username = (context.options.get("username") or "").strip().lstrip("@")
        valid = re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", username
        )
        if not valid:
            return Result(
                success=False,
                error="GitHub username must be 1-39 alphanumeric characters or hyphens.",
            )

        url = GITHUB_API.format(username=quote(username, safe=""))
        try:
            with HttpClient(headers={"Accept": "application/vnd.github+json"}) as client:
                response = client.get(url, timeout=20, strict=False)
        except Exception as exc:
            return Result(success=False, error=f"Request failed: {exc}")
        if response.status_code == 404:
            return Result(success=False, error=f"GitHub user not found: {username}")
        if response.status_code == 403:
            return Result(
                success=False,
                error="GitHub unauthenticated rate limit reached; try again later.",
            )
        if response.status_code != 200:
            return Result(
                success=False,
                error=f"GitHub lookup failed (HTTP {response.status_code}).",
            )
        try:
            profile = json.loads(response.content)
        except Exception:
            return Result(success=False, error="Failed to parse GitHub response.")
        if not isinstance(profile, dict) or not profile.get("login"):
            return Result(success=False, error="GitHub response has no profile.")

        lines = [
            f"GitHub user: {profile.get('login')} (#{profile.get('id', '?')})",
            f"  Name: {profile.get('name') or '-'}",
            f"  Bio: {str(profile.get('bio') or '-').replace(chr(10), ' ')}",
            f"  Location: {profile.get('location') or '-'}",
            f"  Company: {profile.get('company') or '-'}",
            f"  Blog: {profile.get('blog') or '-'}",
            f"  Email: {profile.get('email') or '-'}",
            f"  Twitter/X: {profile.get('twitter_username') or '-'}",
            f"  Followers: {profile.get('followers', 0)}  Following: {profile.get('following', 0)}",
            "  Public repos: "
            f"{profile.get('public_repos', 0)}  Gists: {profile.get('public_gists', 0)}",
            f"  Created: {str(profile.get('created_at', '-'))[:10]}",
            f"  Updated: {str(profile.get('updated_at', '-'))[:10]}",
        ]
        if profile.get("avatar_url"):
            lines.append(f"  Avatar: {profile['avatar_url']}")
        lines.append(f"  Profile: {profile.get('html_url', '-')}")
        lines.append("  Source: GitHub public REST API (60 requests/hour unauthenticated).")
        return Result(success=True, data={"result": "\n".join(lines)})
