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
from sharkit.config.policy import ToolPolicy, load_policy
from sharkit.mcp.resources import RECIPES, resource_document
from sharkit.tools._aliases import canonicalize_options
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
    "data.result as text) and error (string or null). Use find_tools to locate "
    "a tool by keyword or category and tool_help to see its full option docs, "
    "examples and tags. MCP resources publish category lists, per-tool docs and "
    "investigation recipes under sharkit://. "
    "Options not provided fall back to the tool's declared defaults; check each "
    "tool's input schema for required options and allowed values. If a tool "
    "answers that it is not installed, call the tool_install tool "
    "(action=install, name=<tool>) to install it on demand, then call the tool "
    "again; action=list shows the closed catalog of installable external tools."
)

# Framework-level tools: they do not live in the registry, but are published
# alongside it so an agent can explore a large catalog without loading every
# tool schema into its context first.
META_TOOLS: dict[str, tuple[str, dict[str, Any]]] = {
    "find_tools": (
        "Find sharkit tools by keyword or category",
        {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Keyword matched against name, path and description",
                },
                "category": {
                    "type": "string",
                    "description": "Limit results to a category, e.g. osint.recon.network",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum results to return (default 20)",
                    "default": 20,
                },
            },
            "required": [],
        },
    ),
    "tool_help": (
        "Show a tool's full options and documentation",
        {
            "type": "object",
            "properties": {
                "tool": {
                    "type": "string",
                    "description": "MCP name, full path or short tool name",
                }
            },
            "required": ["tool"],
        },
    ),
}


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


def _tool_slug(path: str, basenames: dict[str, int]) -> str:
    basename = path.split("/")[-1]
    name = basename if basenames[basename] == 1 else path.replace("/", "_")
    return _UNSAFE_NAME_CHARS.sub("_", name)


def tool_paths_by_name(registry: ToolRegistry) -> dict[str, str]:
    """Map each MCP-safe tool name to its registry path."""
    paths = registry.get_all_tools()
    basenames: dict[str, int] = {}
    for path in paths:
        basename = path.split("/")[-1]
        basenames[basename] = basenames.get(basename, 0) + 1
    return {_tool_slug(path, basenames): path for path in paths}


def map_tool_names(registry: ToolRegistry) -> dict[str, type[Tool]]:
    """Map MCP-safe tool names to tool classes.

    Uses the short name (path basename) when it is unique across the registry
    and falls back to the full path with ``/`` replaced by ``_`` otherwise.
    """
    paths = registry.get_all_tools()
    return {
        name: paths[path] for name, path in tool_paths_by_name(registry).items()
    }


def normalize_arguments(
    arguments: dict[str, Any], options_def: dict[str, OptionDefinition]
) -> dict[str, str]:
    """Coerce MCP (JSON) arguments into the string option values tools expect.

    ``null`` and blank strings mean "not set" and are dropped, so optional
    options fall back to their defaults (and required ones are reported as
    missing) instead of a tool receiving ``"None"`` or an empty string.
    """
    arguments = canonicalize_options(arguments, options_def)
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


def find_tools_payload(
    registry: ToolRegistry, paths_by_name: dict[str, str], arguments: dict[str, Any]
) -> dict[str, Any]:
    """Search the catalog without returning every tool schema to the client."""
    query = str(arguments.get("query") or "").strip().lower()
    category = str(arguments.get("category") or "").strip().lower()
    try:
        limit = max(1, min(int(arguments.get("limit", 20)), 100))
    except (TypeError, ValueError):
        limit = 20

    matches: list[dict[str, Any]] = []
    for name, path in sorted(paths_by_name.items()):
        tool_class = registry.get_tool(path)
        if tool_class is None:
            continue
        meta = tool_class.metadata
        haystack = " ".join(
            [name, path, meta.name, meta.description, meta.category, *meta.tags]
        ).lower()
        if query and query not in haystack:
            continue
        if category and category not in f"{meta.category} {path}".lower():
            continue
        matches.append(
            {
                "name": name,
                "path": path,
                "category": meta.category,
                "description": meta.description,
                "tags": list(meta.tags),
            }
        )
        if len(matches) >= limit:
            break

    return {
        "success": True,
        "data": {"tools": matches, "count": len(matches)},
        "error": None,
    }


def tool_help_payload(
    registry: ToolRegistry, paths_by_name: dict[str, str], arguments: dict[str, Any]
) -> dict[str, Any]:
    """Return full metadata and option docs for one tool."""
    key = str(arguments.get("tool") or "").strip()
    # Only tools visible under their MCP name may be inspected: a denied tool
    # must not leak through tool_help even if it is still in the registry.
    path = paths_by_name.get(key)
    if path is None and key in paths_by_name.values():
        path = key
    if path is None:
        candidates = [
            cls
            for cls in registry.get_all_tools().values()
            if cls.metadata.name.lower() == key.lower()
        ]
        if candidates:
            candidate_path = registry.get_tool_path(candidates[0].metadata.name)
            if candidate_path in paths_by_name.values():
                path = candidate_path
    tool_class = registry.get_tool(path) if path is not None else None

    if tool_class is None:
        return {
            "success": False,
            "data": {},
            "error": f"Unknown tool: {key or '(empty)'}. Use find_tools to discover tools.",
        }

    meta = tool_class.metadata
    options = tool_class().get_options()
    return {
        "success": True,
        "data": {
            "name": meta.name,
            "path": path,
            "description": meta.description,
            "category": meta.category,
            "author": meta.author,
            "version": meta.version,
            "safety": meta.safety,
            "installable": meta.install is not None,
            "tags": meta.tags,
            "examples": meta.examples,
            "options": [
                {
                    "name": opt.name,
                    "description": opt.description,
                    "required": opt.required,
                    "default": opt.default,
                    "type": opt.type,
                    "choices": opt.choices or [],
                }
                for opt in options.values()
            ],
        },
        "error": None,
    }


def build_server(registry: ToolRegistry, policy: ToolPolicy | None = None) -> Server:
    """Build the low-level MCP server exposing the registered tools.

    ``policy`` hides tools from ``tools/list``, ``find_tools``, ``tool_help``,
    resource documents and ``tools/call``. The default policy shows every
    tool up to ``moderate`` safety.
    """
    from mcp import types as mcp_types
    from mcp.server.lowlevel import Server as LowLevelServer

    policy = policy or ToolPolicy()
    all_tools = map_tool_names(registry)
    all_paths = tool_paths_by_name(registry)

    # Keep tools and paths consistent: a denied tool must disappear from every
    # discovery surface, not just from the tools/list response.
    tools: dict[str, type[Tool]] = {}
    paths_by_name: dict[str, str] = {}
    for name, path in sorted(all_paths.items()):
        metadata = all_tools[name].metadata
        if not policy.allows(metadata.safety, name, path, metadata.name):
            continue
        tools[name] = all_tools[name]
        paths_by_name[name] = path

    async def on_list_tools(
        ctx: ServerRequestContext[Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListToolsResult:
        listed: list[mcp_types.Tool] = []
        for name, (description, schema) in sorted(META_TOOLS.items()):
            listed.append(
                mcp_types.Tool(
                    name=name, description=description, input_schema=schema
                )
            )
        for name, tool_class in sorted(tools.items()):
            metadata = tool_class.metadata
            tool_description = metadata.description
            if metadata.category:
                tool_description += f" (category: {metadata.category})"
            if metadata.safety != "safe":
                tool_description += f" [safety: {metadata.safety}]"
            listed.append(
                mcp_types.Tool(
                    name=name,
                    description=tool_description,
                    input_schema=tool_input_schema(tool_class().get_options()),
                )
            )
        return mcp_types.ListToolsResult(tools=listed)

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: mcp_types.CallToolRequestParams
    ) -> mcp_types.CallToolResult:
        arguments = params.arguments or {}
        if params.name == "find_tools":
            payload: dict[str, Any] = find_tools_payload(
                registry, paths_by_name, arguments
            )
        elif params.name == "tool_help":
            payload = tool_help_payload(registry, paths_by_name, arguments)
        else:
            tool_class = tools.get(params.name)
            if tool_class is None:
                payload = {
                    "success": False,
                    "data": {},
                    "error": f"Unknown tool: {params.name}",
                }
            else:
                payload = execute_tool(tool_class, arguments)

        text = serialize_payload(payload)

        return mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text=text)],
            is_error=not payload.get("success", False),
        )

    async def on_list_resources(
        ctx: ServerRequestContext[Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListResourcesResult:
        listed: list[mcp_types.Resource] = [
            mcp_types.Resource(
                uri="sharkit://categories",
                name="sharkit categories",
                description="Visible sharkit tools grouped by category",
                mime_type="text/markdown",
            )
        ]
        for key in sorted(RECIPES):
            listed.append(
                mcp_types.Resource(
                    uri=f"sharkit://recipes/{key}",
                    name=f"recipe: {key}",
                    description=f"Investigation recipe: {key}",
                    mime_type="text/markdown",
                )
            )
        return mcp_types.ListResourcesResult(resources=listed)

    async def on_list_resource_templates(
        ctx: ServerRequestContext[Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListResourceTemplatesResult:
        return mcp_types.ListResourceTemplatesResult(
            resource_templates=[
                mcp_types.ResourceTemplate(
                    uri_template="sharkit://tools/{name}",
                    name="tool documentation",
                    description="Full documentation for one visible sharkit tool",
                    mime_type="text/markdown",
                )
            ]
        )

    async def on_read_resource(
        ctx: ServerRequestContext[Any], params: mcp_types.ReadResourceRequestParams
    ) -> mcp_types.ReadResourceResult:
        document = resource_document(params.uri, registry, paths_by_name)
        if document is None:
            raise ValueError(f"Unknown resource: {params.uri}")
        return mcp_types.ReadResourceResult(
            contents=[
                mcp_types.TextResourceContents(
                    uri=params.uri, mime_type="text/markdown", text=document
                )
            ]
        )

    return LowLevelServer(
        SERVER_NAME,
        version=__version__,
        description="OSINT / HUMINT / GEOINT research tools from the sharkit framework.",
        instructions=_INSTRUCTIONS,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        on_list_resources=on_list_resources,
        on_list_resource_templates=on_list_resource_templates,
        on_read_resource=on_read_resource,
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

    try:
        policy = load_policy(get_config_dir())
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    server = build_server(build_registry(), policy)

    async def _run() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )

    anyio.run(_run)
    return 0
