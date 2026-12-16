from __future__ import annotations

import json
from typing import Any

from sharkit.network.client import HttpClient
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)

HASHLOOKUP_API = "https://hashlookup.circl.lu/lookup"

# Hash algorithm guessed from the hex digest length.
_ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}


class CIRCLHashlookupTool(Tool):
    metadata = ToolMetadata(
        name="circl_hashlookup",
        description="Look up hashes in CIRCL",
        category="osint.recon.leaks",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#3498DB",
        examples=["sharkit run circl_hashlookup --hash 5f4dcc3b5aa765d61d8327deb882cf99"],
        tags=["hash", "malware", "circl", "lookup"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "hash": OptionDefinition(
                name="hash",
                description="File hash to look up (MD5, SHA1 or SHA256, auto-detected by length)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        file_hash = (context.options.get("hash") or "").strip().upper()
        if not file_hash:
            return Result(success=False, error="Option 'hash' is required.")

        algorithm = _ALGORITHMS.get(len(file_hash))
        if algorithm is None or not all(c in "0123456789ABCDEF" for c in file_hash):
            return Result(
                success=False,
                error="Not a hex digest: expected 32 (MD5), 40 (SHA1) or 64 (SHA256) characters.",
            )

        url = f"{HASHLOOKUP_API}/{algorithm}/{file_hash}"
        with HttpClient() as client:
            try:
                # 404 is the documented "hash not in the database" answer, not a failure.
                resp = client.get(url, timeout=30, strict=False)
            except Exception as exc:
                return Result(success=False, error=f"Request failed: {exc}")

        if resp.status_code == 404:
            lines = [
                f"Hash lookup for {file_hash}:",
                f"  Algorithm: {algorithm.upper()}",
                "  Status:    not present in the database",
                "  Note:      unknown to CIRCL; that does not prove the file is safe.",
            ]
            return Result(
                success=True,
                data={
                    "result": "\n".join(lines),
                    "hash": file_hash,
                    "algorithm": algorithm,
                    "found": False,
                },
            )

        if resp.status_code != 200:
            return Result(
                success=False,
                error=f"HTTP {resp.status_code} for {url}",
            )

        try:
            data: Any = json.loads(resp.content)
        except json.JSONDecodeError:
            return Result(
                success=False,
                error=f"Failed to parse response (status {resp.status_code})",
            )
        if not isinstance(data, dict):
            return Result(success=False, error="Unexpected payload from hashlookup.")

        lines = [
            f"Hash lookup for {file_hash}:",
            f"  Algorithm: {algorithm.upper()}",
            "  Status:    known",
        ]
        filename = data.get("FileName")
        if filename:
            lines.append(f"  Filename:  {filename}")
        size = data.get("FileSize")
        if size:
            lines.append(f"  File size: {size} bytes")
        mime = data.get("mimetype")
        if mime:
            lines.append(f"  MIME type: {mime}")
        malicious = data.get("KnownMalicious")
        if malicious:
            lines.append(f"  Malicious: reported by {malicious}")
        db = data.get("db")
        if db:
            lines.append(f"  Database:  {db}")
        source = data.get("source")
        if source:
            lines.append(f"  Source:    {source}")
        trust = data.get("hashlookup:trust")
        if trust is not None:
            lines.append(f"  Trust:     {trust}")
        for label, key in (("MD5", "MD5"), ("SHA-1", "SHA-1"), ("SHA-256", "SHA-256")):
            value = data.get(key)
            if value and str(value).upper() != file_hash:
                lines.append(f"  {label + ':':11} {value}")
        ssdeep = data.get("SSDEEP")
        if ssdeep:
            lines.append(f"  SSDEEP:    {ssdeep}")
        tlsh = data.get("TLSH")
        if tlsh:
            lines.append(f"  TLSH:      {tlsh}")
        parents = data.get("parents")
        if isinstance(parents, list) and parents:
            lines.append(f"  Parent files: {len(parents)}")

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "hash": file_hash,
                "algorithm": algorithm,
                "found": True,
                "filename": str(filename or ""),
                "malicious": str(malicious or ""),
            },
        )
