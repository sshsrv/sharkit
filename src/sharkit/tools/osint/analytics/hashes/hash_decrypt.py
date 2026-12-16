from __future__ import annotations

import json
import socket

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

HASH_DECRYPT_API = "https://api.hash-decrypt.io/v1"
HASH_DECRYPT_HOST = "api.hash-decrypt.io"
SERVICE_DOWN = (
    f"{HASH_DECRYPT_HOST} does not resolve any more: the hash-decrypt.io "
    "service appears to be offline. No public successor API exists yet; try "
    "circl_hashlookup or hash_lookup for known-hash lookups."
)

VALID_TYPES = ("md5", "sha1", "sha256", "sha512")


class HashDecryptTool(Tool):
    metadata = ToolMetadata(
        name="hash_decrypt",
        description="Look up hashes on hash-decrypt.io",
        category="osint.analytics.hashes",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#E74C3C",
        examples=[
            "sharkit run hash_decrypt --hash 5f4dcc3b5aa765d61d8327deb882cf99 --type example",
        ],
        tags=["hash", "crack", "decrypt", "password"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "hash": OptionDefinition(
                name="hash",
                description="The hash to look up",
                required=True,
            ),
            "type": OptionDefinition(
                name="type",
                description="Hash algorithm type",
                required=True,
                choices=list(VALID_TYPES),
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        file_hash = context.options.get("hash") or ""
        if not file_hash:
            return Result(success=False, error="Option 'hash' is required.")

        hash_type = (context.options.get("type") or "").strip().lower()
        if hash_type not in VALID_TYPES:
            choices = ", ".join(sorted(VALID_TYPES))
            return Result(
                success=False,
                error=f"Invalid type '{hash_type}'. Choose from: {choices}",
            )

        url = f"{HASH_DECRYPT_API}/{hash_type}/{file_hash}"
        # Fail fast with a clear message while the service is down; this also
        # keeps working unchanged if the domain ever comes back.
        try:
            socket.getaddrinfo(HASH_DECRYPT_HOST, 443)
        except socket.gaierror:
            return Result(success=False, error=SERVICE_DOWN)

        with HttpClient() as client:
            try:
                resp = client.get(url, timeout=30)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        try:
            data = json.loads(resp.content)
        except Exception:
            return Result(
                success=False,
                error=f"Failed to parse response (status {resp.status_code})",
            )

        if data.get("found"):
            lines: list[str] = [
                f"Hash decryption for {file_hash} ({hash_type}):",
                "  Status: Found",
                f"  Plaintext: {data.get('plaintext', 'N/A')}",
                f"  Algorithm: {data.get('algorithm', 'N/A')}",
            ]
        else:
            lines = [
                f"Hash decryption for {file_hash} ({hash_type}):",
                "  Status: Not found",
            ]

        result_text = "\n".join(lines)
        return Result(success=True, data={"result": result_text})
