"""MCP server exposing sharkit tools to MCP clients (opencode, sharkai, ...).

The AI lives *outside* sharkit: this module only publishes the existing
``Tool`` registry over the Model Context Protocol, so any MCP-capable agent
can call the framework's tools. Nothing here calls a model or stores a key.
"""

from __future__ import annotations

import json
import re
import sys
from typing import TYPE_CHECKING, Any

from sharkit import __version__
from sharkit.config.paths import get_config_dir
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Tool,
    parse_bool,
    validate_options,
)
from sharkit.tools.loader import build_registry
from sharkit.tools.registry import ToolRegistry

if TYPE_CHECKING:
    from mcp import types as mcp_types
    from mcp.server.context import ServerRequestContext
    from mcp.server.lowlevel import Server

SERVER_NAME = "sharkit"

# Cap on the JSON payload returned per tool call, so a chatty external tool
# cannot blow up the model's context window.
MAX_RESULT_CHARS = 20_000

# MCP tool names are restricted to [A-Za-z0-9_-]; anything else is replaced.
_UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9_-]")

_INSTRUCTIONS = (
    "sharkit exposes OSINT / HUMINT / GEOINT research tools. Every tool call "
    "returns JSON with three keys: success (bool), data (the result, usually "
    "data.result as text) and error (string or null). Options not provided "
    "fall back to the tool's declared defaults; check each tool's input schema "
    "for required options and allowed values. If a tool answers that it is not "
    "installed, call the tool_install tool (action=install, name=<tool>) to "
    "install it on demand, then call the tool again; action=list shows the "
    "closed catalog of installable external tools."
)


def option_schema(opt: OptionDefinition) -> dict[str, Any]:
    """Turn one OptionDefinition into a JSON Schema property."""
    if opt.type == "bool":
        schema: dict[str, Any] = {"type": "boolean", "description": opt.description}
        if opt.default is not None:
            try:
                schema["default"] = parse_bool(opt.default)
            except ValueError:
                schema["default"] = False
        else:
            # A bool flag is off unless the tool explicitly defaults it on.
            schema["default"] = False
        return schema

    schema = {"type": "string", "description": opt.description}
    if opt.choices:
        schema["enum"] = list(opt.choices)
    if opt.default is not None:
        schema["default"] = opt.default
    return schema


def tool_input_schema(options: dict[str, OptionDefinition]) -> dict[str, Any]:
    """Build the JSON Schema for a tool's options."""
    return {
        "type": "object",
        "properties": {name: option_schema(opt) for name, opt in options.items()},
        "required": [
            name
            for name, opt in options.items()
            if opt.required and opt.default is None
        ],
    }


def map_tool_names(registry: ToolRegistry) -> dict[str, type[Tool]]:
    """Map MCP-safe tool names to tool classes.

    Uses the short name (path basename) when it is unique across the registry
    and falls back to the full path with ``/`` replaced by ``_`` otherwise.
    """
    basenames: dict[str, int] = {}
    for path in registry.get_all_tools():
        basenames[path.split("/")[-1]] = basenames.get(path.split("/")[-1], 0) + 1

    mapping: dict[str, type[Tool]] = {}
    for path, tool_class in registry.get_all_tools().items():
        basename = path.split("/")[-1]
        name = basename if basenames[basename] == 1 else path.replace("/", "_")
        mapping[_UNSAFE_NAME_CHARS.sub("_", name)] = tool_class
    return mapping


def normalize_arguments(
    arguments: dict[str, Any], options_def: dict[str, OptionDefinition]
) -> dict[str, str]:
    """Coerce MCP (JSON) arguments into the string option values tools expect.

    ``null`` and blank strings mean "not set" and are dropped, so optional
    options fall back to their defaults (and required ones are reported as
    missing) instead of a tool receiving ``"None"`` or an empty string.
    """
    normalized: dict[str, str] = {}
    for key, value in arguments.items():
        if value is None:
            continue
        if isinstance(value, bool):
            normalized[key] = "true" if value else "false"
        elif isinstance(value, str):
            if not value.strip():
                continue
            normalized[key] = value
        else:
            normalized[key] = str(value)
    return normalized


def serialize_payload(payload: dict[str, Any]) -> str:
    """Serialize a tool result without ever emitting invalid JSON.

    Truncating the final JSON document in the middle of a string (the obvious
    implementation) breaks every MCP client that parses the payload. Instead,
    shrink the tool's main text field first; if some other field is still too
    large, fall back to a small, valid envelope that contains the truncated
    document as text.
    """
    marker = "\n... [truncated]"
    text = json.dumps(payload, default=str)
    if len(text) <= MAX_RESULT_CHARS:
        return text

    data = payload.get("data")
    if isinstance(data, dict):
        for key in ("result", "output"):
            value = data.get(key)
            if isinstance(value, str):
                keep = max(0, len(value) - (len(text) - MAX_RESULT_CHARS) - 64)
                trimmed = dict(payload)
                trimmed_data = dict(data)
                trimmed_data[key] = value[:keep] + marker
                trimmed["data"] = trimmed_data
                candidate = json.dumps(trimmed, default=str)
                if len(candidate) <= MAX_RESULT_CHARS:
                    return candidate

    # Some non-result field is huge: keep the outer document valid and put
    # as much of the serialized payload as fits inside a normal result string.
    # Binary-search the cut point: JSON escaping can expand the text, so a
    # plain character slice would not guarantee the cap.
    def envelope(snippet: str) -> str:
        return json.dumps(
            {
                "success": payload.get("success", False),
                "data": {"result": snippet + marker},
                "error": payload.get("error"),
                "truncated": True,
            },
            default=str,
        )

    best = envelope("")
    low, high = 0, len(text)
    while low <= high:
        mid = (low + high) // 2
        candidate = envelope(text[:mid])
        if len(candidate) <= MAX_RESULT_CHARS:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


def execute_tool(
    tool_class: type[Tool], arguments: dict[str, Any]
) -> dict[str, Any]:
    """Run a tool from MCP arguments and return a JSON-ready payload.

    Never prints: ``renderer=None`` puts external tools in capture mode, so
    their output lands in ``data`` instead of corrupting the MCP stream.
    """
    tool = tool_class()
    options_def = tool.get_options()
    options = normalize_arguments(arguments, options_def)

    errors = validate_options(options, options_def)
    if errors:
        return {"success": False, "data": {}, "error": "; ".join(errors)}

    for name, opt in options_def.items():
        if name not in options and opt.default is not None:
            options[name] = opt.default

    config_dir = get_config_dir()
    config_dir.mkdir(parents=True, exist_ok=True)

    context = ExecutionContext(
        tool_name=tool.metadata.name,
        options=options,
        config_dir=config_dir,
        renderer=None,
    )

    try:
        result = tool.execute(context)
    except KeyboardInterrupt:
        return {"success": False, "data": {}, "error": "Aborted (Ctrl+C)."}
    except Exception as exc:  # noqa: BLE001 - a tool crash must not kill the server
        return {"success": False, "data": {}, "error": str(exc)}

    return {"success": result.success, "data": result.data, "error": result.error}


def build_server(registry: ToolRegistry) -> Server:
    """Build the low-level MCP server exposing every registered tool."""
    from mcp import types as mcp_types
    from mcp.server.lowlevel import Server as LowLevelServer

    tools = map_tool_names(registry)

    async def on_list_tools(
        ctx: ServerRequestContext[Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListToolsResult:
        listed: list[mcp_types.Tool] = []
        for name, tool_class in sorted(tools.items()):
            metadata = tool_class.metadata
            description = metadata.description
            if metadata.category:
                description += f" (category: {metadata.category})"
            if metadata.safety != "safe":
                description += f" [safety: {metadata.safety}]"
            listed.append(
                mcp_types.Tool(
                    name=name,
                    description=description,
                    input_schema=tool_input_schema(tool_class().get_options()),
                )
            )
        return mcp_types.ListToolsResult(tools=listed)

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: mcp_types.CallToolRequestParams
    ) -> mcp_types.CallToolResult:
        tool_class = tools.get(params.name)
        if tool_class is None:
            payload: dict[str, Any] = {
                "success": False,
                "data": {},
                "error": f"Unknown tool: {params.name}",
            }
        else:
            payload = execute_tool(tool_class, params.arguments or {})

        text = serialize_payload(payload)

        return mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text=text)],
            is_error=not payload.get("success", False),
        )

    return LowLevelServer(
        SERVER_NAME,
        version=__version__,
        description="OSINT / HUMINT / GEOINT research tools from the sharkit framework.",
        instructions=_INSTRUCTIONS,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )


def serve(args: list[str] | None = None) -> int:
    """Run the MCP server on stdio (entry point for ``sharkit mcp``)."""
    if args:
        print(
            f"error: sharkit mcp takes no options (got: {' '.join(args)})",
            file=sys.stderr,
        )
        return 2  # usage error, mirrors cli.EXIT_USAGE

    try:
        import anyio
        from mcp.server.stdio import stdio_server
    except ImportError:
        print(
            'error: the MCP server needs the optional "mcp" package: '
            'pip install "sharkit[mcp]"',
            file=sys.stderr,
        )
        return 1

    server = build_server(build_registry())

    async def _run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )

    anyio.run(_run)
    return 0
