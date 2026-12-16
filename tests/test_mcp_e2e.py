"""End-to-end test of the MCP protocol served by ``sharkit mcp``.

Talks real JSON-RPC over stdio to an actual server process. Nothing here
touches the network: the success case uses ``base64_tool``, a local tool.
Skipped cleanly when the optional ``mcp`` extra is not installed.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

mcp = pytest.importorskip("mcp", reason="MCP support needs the sharkit[mcp] extra")
stdio_client = pytest.importorskip("mcp.client.stdio").stdio_client

ClientSession = mcp.ClientSession
StdioServerParameters = mcp.StdioServerParameters

# Import sharkit from the source tree so the test never depends on an
# editable install being present in the interpreter running pytest.
_SRC = str(Path(__file__).resolve().parents[1] / "src")
_ENV = {
    **os.environ,
    "PYTHONPATH": os.pathsep.join(p for p in (_SRC, os.environ.get("PYTHONPATH", "")) if p),
}


async def _scenario() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "sharkit", "mcp"],
        env=_ENV,
    )

    async with (
        asyncio.timeout(60),
        stdio_client(params) as (read, write),
        ClientSession(read, write) as session,
    ):
        # 1. Handshake.
        init = await session.initialize()
        assert init.server_info.name == "sharkit"
        assert init.server_info.version

        # 2. tools/list: one entry per tool, no duplicate names.
        listed = await session.list_tools()
        names = [tool.name for tool in listed.tools]
        assert len(names) >= 40, f"expected the full tool set, got {len(names)}"
        assert len(names) == len(set(names)), "MCP tool names must be unique"
        assert "ip_info" in names
        assert "base64_tool" in names
        assert "find_tools" in names
        assert "tool_help" in names
        # scraperx was removed: its PyPI wheel ships no binary.
        assert "scraperx" not in names

        # 3. Schemas are generated from each tool's options.
        ip_info = next(t for t in listed.tools if t.name == "ip_info")
        assert ip_info.input_schema["required"] == ["ip"]
        dns = next(t for t in listed.tools if t.name == "dns_lookup")
        assert "enum" in dns.input_schema["properties"]["type"]
        blackbird = next(t for t in listed.tools if t.name == "blackbird")
        assert blackbird.input_schema["properties"]["pdf"]["type"] == "boolean"

        # 4. A real call, answered with the standard payload shape.
        result = await session.call_tool(
            "base64_tool", {"text": "hello", "mode": "encode"}
        )
        assert result.is_error is False
        payload = json.loads(result.content[0].text)
        assert payload["success"] is True
        assert payload["error"] is None
        assert "aGVsbG8=" in payload["data"]["result"]

        # 5. Catalog discovery tools work over the real protocol.
        found = await session.call_tool("find_tools", {"query": "shodan"})
        assert found.is_error is False
        payload = json.loads(found.content[0].text)
        assert any(item["name"] == "shodan_internetdb" for item in payload["data"]["tools"])

        helped = await session.call_tool("tool_help", {"tool": "base64_tool"})
        assert helped.is_error is False
        payload = json.loads(helped.content[0].text)
        assert payload["data"]["name"] == "base64_tool"
        assert any(opt["name"] == "mode" for opt in payload["data"]["options"])

        # 6. Missing required option -> validation error, not a crash.
        result = await session.call_tool("ip_info", {})
        assert result.is_error is True
        payload = json.loads(result.content[0].text)
        assert payload["success"] is False
        assert "missing required option" in payload["error"]

        # 7. Unknown tool -> contained error.
        result = await session.call_tool("no_such_tool", {"x": 1})
        assert result.is_error is True
        assert "Unknown tool" in result.content[0].text

        # 8. MCP resources expose docs/recipes.
        resources = await session.list_resources()
        uris = {str(r.uri) for r in resources.resources}
        assert "sharkit://categories" in uris
        assert "sharkit://recipes/domain" in uris

        templates = await session.list_resource_templates()
        t_uris = {tmpl.uri_template for tmpl in templates.resource_templates}
        assert "sharkit://tools/{name}" in t_uris

        cat = await session.read_resource("sharkit://categories")
        cat_text = cat.contents[0].text
        assert "sharkit tool categories" in cat_text
        assert "ip_info" in cat_text

        recipe = await session.read_resource("sharkit://recipes/dependencies")
        assert "osv_check" in recipe.contents[0].text

        # 9. Value outside a declared choices set -> validation error.
        result = await session.call_tool(
            "base64_tool", {"text": "x", "mode": "warp"}
        )
        assert result.is_error is True
        assert "choices" in result.content[0].text


def test_mcp_protocol_end_to_end() -> None:
    asyncio.run(_scenario())
