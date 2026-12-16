from __future__ import annotations

import base64
import json
import time
from datetime import UTC, datetime

from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
)


def b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def _claim_time(value: object) -> str:
    try:
        stamp = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return str(value)
    when = datetime.fromtimestamp(stamp, UTC)
    delta = stamp - time.time()
    relative = (
        f"{-delta / 86400:.0f}d ago" if delta < 0 else f"in {delta / 86400:.0f}d"
    )
    return f"{when.isoformat()} ({relative})"


class JWTDecodeTool(Tool):
    metadata = ToolMetadata(
        name="jwt_decode",
        description="Decode JWT payloads offline",
        category="osint.analytics.text",
        author="sharkit",
        version="0.1.0",
        safety="safe",
        color="#9B59B6",
        examples=["sharkit run jwt_decode --token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig"],
        tags=["jwt", "token", "decode", "claims"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "token": OptionDefinition(
                name="token",
                description="JWT to decode (the three dot-separated segments)",
                required=True,
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        token = (context.options.get("token") or "").strip().strip('"')
        if not token:
            return Result(success=False, error="Option 'token' is required.")

        parts = token.split(".")
        if len(parts) != 3:
            return Result(
                success=False,
                error=(
                    f"A JWT has3 dot-separated segments, got {len(parts)}. "
                    "Check that the whole token was pasted."
                ),
            )

        try:
            header_raw = b64url_decode(parts[0])
            payload_raw = b64url_decode(parts[1])
        except Exception:
            return Result(
                success=False,
                error="The token segments are not valid base64url.",
            )

        try:
            header = json.loads(header_raw)
        except Exception:
            return Result(success=False, error="The JWT header is not valid JSON.")
        try:
            payload = json.loads(payload_raw)
        except Exception:
            return Result(success=False, error="The JWT payload is not valid JSON.")
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return Result(
                success=False,
                error="The JWT header and payload must be JSON objects.",
            )

        warnings: list[str] = []
        alg = str(header.get("alg", "?"))
        if alg.lower() == "none":
            warnings.append(
                'alg is "none": the token is unsigned — anyone can forge it.'
            )

        lines = ["JWT decoded (offline, signature NOT verified):", ""]
        lines.append("Header:")
        for key, value in header.items():
            lines.append(f"  {key}: {value}")
        lines.append("")
        lines.append("Claims:")

        time_claims = {"exp", "nbf", "iat", "auth_time", "updated_at"}
        for key, value in payload.items():
            if key in time_claims:
                lines.append(f"  {key}: {_claim_time(value)}")
            elif isinstance(value, (dict, list)):
                lines.append(f"  {key}: {json.dumps(value, ensure_ascii=False)}")
            else:
                lines.append(f"  {key}: {value}")

        exp = payload.get("exp")
        try:
            if exp is not None and float(exp) < time.time():
                warnings.append("The token is EXPIRED (exp is in the past).")
        except (TypeError, ValueError):
            warnings.append("The exp claim is not a numeric timestamp.")

        if not any(k in payload for k in ("exp", "nbf", "iat")):
            warnings.append("No exp/nbf/iat claims: lifetime cannot be judged.")

        lines.append("")
        lines.append(
            f"Signature: segment present ({len(parts[2])} base64url chars), "
            "not verified — this tool has no key and never contacts the network."
        )
        if warnings:
            lines.append("")
            lines.append("Warnings:")
            lines.extend(f"  ! {w}" for w in warnings)

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "alg": alg,
                "warnings": warnings,
                "claims": payload,
            },
        )
