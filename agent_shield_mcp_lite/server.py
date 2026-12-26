"""Agent Shield Lite MCP server: newline-delimited JSON-RPC 2.0 over stdio.

Pure Python 3.9+ standard library. No network, no filesystem access, no
environment variables, no state kept between requests.

Wire protocol
-------------
The server is dual-era and serves both protocol eras on the same stdio pipe:

* legacy handshake (protocol versions 2025-11-25 and earlier):
  ``initialize`` -> ``notifications/initialized`` -> ``tools/list`` /
  ``tools/call`` / ``ping``;
* modern per-request metadata (protocol version 2026-07-28):
  ``server/discover`` plus stateless requests whose ``params._meta`` carries
  ``io.modelcontextprotocol/protocolVersion``.

Tools: ``scan_text``, ``scan_email`` and ``list_rules`` - the eight
deterministic Agent Shield Lite rules, run locally before a model reads the
untrusted text or e-mail.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from .engine import LITE_ENGINE_VERSION, rule_catalog
from .engine import scan_email as _scan_email
from .engine import scan_text as _scan_text

SERVER_NAME = "agent-shield-mcp-lite"
SERVER_TITLE = "Agent Shield Lite MCP"
VERSION = __version__

MODERN_VERSIONS = ("2026-07-28",)
LEGACY_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SUPPORTED_VERSIONS = MODERN_VERSIONS + LEGACY_VERSIONS
LATEST_LEGACY = LEGACY_VERSIONS[0]

META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
UNSUPPORTED_PROTOCOL_VERSION = -32022

DISCOVER_TTL_MS = 3600000
TOOLS_TTL_MS = 300000

SERVER_INFO = {"name": SERVER_NAME, "title": SERVER_TITLE, "version": VERSION}

INSTRUCTIONS = (
    "Screen untrusted text or an e-mail before a model reads it. Call scan_text or "
    "scan_email and read the verdict (allow / review / block), the 0-100 risk score "
    "and the findings; when the verdict is block, pass the redacted copy on instead "
    "of the original. list_rules explains the eight deterministic rules. Everything "
    "runs locally: no model, no API key, no network."
)

ACTIONS = {"allow": "ALLOW", "review": "WARN", "block": "BLOCK"}


# --------------------------------------------------------------------------- #
# Tool definitions
# --------------------------------------------------------------------------- #

def _finding_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "rule": {"type": "string", "description": "Rule id, e.g. LITE-H01."},
            "layer": {
                "type": "string",
                "enum": ["hidden", "injection", "exfiltration"],
                "description": "Rule layer.",
            },
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium"],
                "description": "Rule severity.",
            },
            "weight": {
                "type": "integer",
                "description": (
                    "Risk points this rule contributes. Each rule counts once per message, "
                    "at its strongest hit."
                ),
            },
            "title": {"type": "string", "description": "Short rule title."},
            "detail": {"type": "string", "description": "Why this match fired."},
            "excerpt": {
                "type": "string",
                "description": "Short matched excerpt. Private-key bodies are never echoed.",
            },
            "span": {
                "type": "array",
                "items": {"type": "integer"},
                "minItems": 2,
                "maxItems": 2,
                "description": "Start and end character offsets within the scanned part.",
            },
            "part": {
                "type": "string",
                "enum": ["subject", "text", "html"],
                "description": "E-mail part the finding came from (scan_email only).",
            },
        },
        "required": ["rule", "layer", "severity", "weight", "title", "detail", "excerpt", "span"],
    }


_VERDICT_PROPERTIES: Dict[str, Any] = {
    "verdict": {
        "type": "string",
        "enum": ["allow", "review", "block"],
        "description": "allow at risk 0, review at risk 1-59, block at risk 60-100.",
    },
    "action": {
        "type": "string",
        "enum": ["ALLOW", "WARN", "BLOCK"],
        "description": "Uppercase verdict: allow -> ALLOW, review -> WARN, block -> BLOCK.",
    },
    "risk": {
        "type": "integer",
        "minimum": 0,
        "maximum": 100,
        "description": (
            "0-100 risk score: the sum of each matched rule's strongest weight, capped at 100."
        ),
    },
    "findings": {
        "type": "array",
        "items": _finding_schema(),
        "description": "One entry per match, sorted by position.",
    },
}


def _read_only(title: str) -> Dict[str, Any]:
    return {
        "title": title,
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_text",
        "title": "Scan text for prompt injection and exfiltration lures",
        "description": (
            "Scan one block of untrusted text (plain text, Markdown or HTML - a web page, "
            "document, chat message or tool result) for hidden prompt-injection instructions "
            "and secret-exfiltration lures before a model reads it. Runs the eight "
            "deterministic Agent Shield Lite rules locally (no model, no network, no API key) "
            "and returns a verdict (allow / review / block), a 0-100 risk score and the "
            "matched findings. With redact=true it also returns the text with every matched "
            "span replaced by [redacted:RULE]. Use it on any text you did not write yourself."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": (
                        "Untrusted text to scan: plain text, Markdown or HTML (a web page, "
                        "document, chat message or tool result)."
                    ),
                },
                "redact": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "When true, also return the text with every matched span replaced by "
                        "[redacted:RULE]. Default false."
                    ),
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": dict(
                _VERDICT_PROPERTIES,
                redacted={
                    "type": "string",
                    "description": (
                        "Present only when redact=true: the input with every matched span "
                        "replaced by [redacted:RULE]."
                    ),
                },
            ),
            "required": ["verdict", "action", "risk", "findings"],
        },
        "annotations": _read_only("Scan text"),
    },
    {
        "name": "scan_email",
        "title": "Scan an e-mail for prompt injection and exfiltration lures",
        "description": (
            "Scan an e-mail for hidden prompt-injection instructions and secret-exfiltration "
            "lures before a model reads it. Pass a raw RFC 822 message in raw_eml, or the "
            "fields from / subject / body_text / body_html (at least one). The subject, "
            "plain-text body and HTML body are scanned separately and every finding says "
            "which part it came from. Runs the eight deterministic Agent Shield Lite rules "
            "locally and returns a verdict (allow / review / block), a 0-100 risk score, "
            "the findings and, with redact=true, the redacted subject, text and HTML."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_eml": {
                    "type": "string",
                    "description": (
                        "A complete RFC 822 / .eml message as text (headers and body). Parsed "
                        "into subject, plain-text and HTML parts. When set, the field "
                        "arguments below are ignored."
                    ),
                },
                "from": {
                    "type": "string",
                    "description": "Sender line, e.g. 'Name <user@example.com>'.",
                },
                "subject": {"type": "string", "description": "Subject line of the e-mail."},
                "body_text": {"type": "string", "description": "Plain-text body."},
                "body_html": {
                    "type": "string",
                    "description": (
                        "HTML body, scanned as-is including comments and invisible characters."
                    ),
                },
                "redact": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "When true, also return the redacted subject, text and HTML. "
                        "Default false."
                    ),
                },
            },
            "anyOf": [
                {"required": ["raw_eml"]},
                {"required": ["from"]},
                {"required": ["subject"]},
                {"required": ["body_text"]},
                {"required": ["body_html"]},
            ],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": dict(
                _VERDICT_PROPERTIES,
                redacted={
                    "type": "object",
                    "description": "Present only when redact=true.",
                    "properties": {
                        "subject": {"type": "string"},
                        "text": {"type": "string"},
                        "html": {"type": "string"},
                    },
                    "required": ["subject", "text", "html"],
                },
            ),
            "required": ["verdict", "action", "risk", "findings"],
        },
        "annotations": _read_only("Scan e-mail"),
    },
    {
        "name": "list_rules",
        "title": "List the eight Agent Shield Lite rules",
        "description": (
            "List the eight deterministic Agent Shield Lite rules with their id, layer "
            "(hidden / injection / exfiltration), severity, weight and a short explanation "
            "of what each rule fires on. Use it to interpret a finding or to show what the "
            "scanner checks. Takes no arguments."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "count": {
                    "type": "integer",
                    "description": "Number of rules exposed by this server (8).",
                },
                "rules": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "description": "Rule id, e.g. LITE-H01."},
                            "layer": {
                                "type": "string",
                                "enum": ["hidden", "injection", "exfiltration"],
                            },
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium"],
                            },
                            "weight": {"type": "integer"},
                            "title": {"type": "string"},
                            "detail": {"type": "string"},
                        },
                        "required": ["id", "layer", "severity", "weight", "title", "detail"],
                    },
                },
            },
            "required": ["count", "rules"],
        },
        "annotations": _read_only("List rules"),
    },
]


# --------------------------------------------------------------------------- #
# Tool handlers
# --------------------------------------------------------------------------- #

class ToolInputError(Exception):
    """Raised when tool arguments are missing or have the wrong type."""


def _flag(arguments: Dict[str, Any], name: str) -> bool:
    value = arguments.get(name, False)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ToolInputError("'%s' must be a boolean (true or false)." % name)
    return value


def _verdict_payload(result: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "verdict": result["verdict"],
        "action": ACTIONS[result["verdict"]],
        "risk": result["risk"],
        "findings": result["findings"],
    }


def _tool_scan_text(arguments: Dict[str, Any]) -> Dict[str, Any]:
    text = arguments.get("text")
    if not isinstance(text, str):
        raise ToolInputError("scan_text requires a string argument 'text'.")
    redact = _flag(arguments, "redact")
    result = _scan_text(text)
    payload = _verdict_payload(result)
    if redact:
        payload["redacted"] = result["redacted"]
    return payload


def _tool_scan_email(arguments: Dict[str, Any]) -> Dict[str, Any]:
    redact = _flag(arguments, "redact")
    raw = arguments.get("raw_eml")
    if raw is not None and not isinstance(raw, str):
        raise ToolInputError("'raw_eml' must be a string containing an RFC 822 message.")
    provided: Dict[str, str] = {}
    for key in ("from", "subject", "body_text", "body_html"):
        value = arguments.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ToolInputError("'%s' must be a string." % key)
        provided[key] = value
    if raw:
        result = _scan_email(raw)
    elif any(value for value in provided.values()):
        result = _scan_email(provided)
    else:
        raise ToolInputError(
            "scan_email needs raw_eml, or at least one of 'from', 'subject', "
            "'body_text', 'body_html'."
        )
    payload = _verdict_payload(result)
    if redact:
        redacted = result["redacted"]
        payload["redacted"] = {
            "subject": redacted["subject"],
            "text": redacted["text"],
            "html": redacted["html"],
        }
    return payload


def _tool_list_rules(_arguments: Dict[str, Any]) -> Dict[str, Any]:
    rules = [
        {
            "id": r["id"],
            "layer": r["layer"],
            "severity": r["severity"],
            "weight": r["weight"],
            "title": r["title"],
            "detail": r["detail"],
        }
        for r in rule_catalog()
    ]
    return {"count": len(rules), "rules": rules}


TOOL_HANDLERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "scan_text": _tool_scan_text,
    "scan_email": _tool_scan_email,
    "list_rules": _tool_list_rules,
}


# --------------------------------------------------------------------------- #
# JSON-RPC 2.0 / MCP
# --------------------------------------------------------------------------- #

def _capabilities() -> Dict[str, Any]:
    return {"tools": {"listChanged": False}}


def _rpc_result(msg_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _rpc_error(msg_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": error}


def _unsupported_version(msg_id: Any, requested: str) -> Dict[str, Any]:
    return _rpc_error(
        msg_id,
        UNSUPPORTED_PROTOCOL_VERSION,
        "Unsupported protocol version",
        {"supported": list(SUPPORTED_VERSIONS), "requested": requested},
    )


def _finalize(result: Dict[str, Any], modern: bool) -> Dict[str, Any]:
    """Add the 2026-07-28 result envelope for modern-era requests only."""
    if modern:
        result["resultType"] = "complete"
        meta = result.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
            result["_meta"] = meta
        meta.setdefault(META_SERVER_INFO, dict(SERVER_INFO))
    return result


def _call_tool(msg_id: Any, params: Dict[str, Any], modern: bool) -> Dict[str, Any]:
    name = params.get("name")
    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(name, str) or name not in TOOL_HANDLERS:
        return _rpc_error(msg_id, INVALID_PARAMS, "Unknown tool: %s" % (name,))
    if not isinstance(arguments, dict):
        return _rpc_error(msg_id, INVALID_PARAMS, "Tool arguments must be a JSON object.")
    try:
        payload = TOOL_HANDLERS[name](arguments)
    except ToolInputError as exc:
        result = {
            "content": [{"type": "text", "text": str(exc)}],
            "isError": True,
        }
        return _rpc_result(msg_id, _finalize(result, modern))
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    result = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": payload,
        "isError": False,
    }
    return _rpc_result(msg_id, _finalize(result, modern))


def process_message(msg: Any) -> Optional[Dict[str, Any]]:
    """Handle one decoded JSON-RPC message. Returns the response, or None."""
    if not isinstance(msg, dict):
        return _rpc_error(None, INVALID_REQUEST, "Invalid Request")
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        # A stray response from the client is ignored; anything else is invalid.
        if msg.get("method") is None and ("result" in msg or "error" in msg):
            return None
        msg_id = msg.get("id") if isinstance(msg.get("id"), (str, int)) else None
        return _rpc_error(msg_id, INVALID_REQUEST, "Invalid Request")

    method = msg["method"]
    is_notification = "id" not in msg
    msg_id = msg.get("id")
    params = msg.get("params")
    if not isinstance(params, dict):
        params = {}

    meta = params.get("_meta")
    meta = meta if isinstance(meta, dict) else {}
    requested_version = meta.get(META_VERSION)
    if not isinstance(requested_version, str):
        requested_version = None

    if requested_version is not None and requested_version not in SUPPORTED_VERSIONS:
        if is_notification:
            return None
        return _unsupported_version(msg_id, requested_version)

    modern = requested_version in MODERN_VERSIONS

    try:
        if method == "server/discover":
            if is_notification:
                return None
            result: Dict[str, Any] = {
                "resultType": "complete",
                "supportedVersions": list(SUPPORTED_VERSIONS),
                "capabilities": _capabilities(),
                "instructions": INSTRUCTIONS,
                "_meta": {META_SERVER_INFO: dict(SERVER_INFO)},
                "ttlMs": DISCOVER_TTL_MS,
                "cacheScope": "public",
            }
            return _rpc_result(msg_id, result)

        if method == "initialize":
            if is_notification:
                return None
            requested = params.get("protocolVersion")
            negotiated = requested if requested in LEGACY_VERSIONS else LATEST_LEGACY
            result = {
                "protocolVersion": negotiated,
                "capabilities": _capabilities(),
                "serverInfo": dict(SERVER_INFO),
                "instructions": INSTRUCTIONS,
            }
            return _rpc_result(msg_id, result)

        if method in ("notifications/initialized", "notifications/cancelled", "initialized"):
            if is_notification:
                return None
            return _rpc_result(msg_id, _finalize({}, modern))

        if method == "ping":
            if is_notification:
                return None
            return _rpc_result(msg_id, _finalize({}, modern))

        if method == "tools/list":
            if is_notification:
                return None
            result = {"tools": TOOLS}
            if modern:
                result["ttlMs"] = TOOLS_TTL_MS
                result["cacheScope"] = "public"
            return _rpc_result(msg_id, _finalize(result, modern))

        if method == "tools/call":
            if is_notification:
                return None
            return _call_tool(msg_id, params, modern)

        if is_notification:
            return None  # unknown notification: ignore
        return _rpc_error(msg_id, METHOD_NOT_FOUND, "Method not found: %s" % method)
    except Exception:  # pragma: no cover - defensive
        traceback.print_exc(file=sys.stderr)
        if is_notification:
            return None
        return _rpc_error(msg_id, INTERNAL_ERROR, "Internal error")


def process_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse one newline-delimited message and handle it."""
    try:
        msg = json.loads(line)
    except ValueError:
        return _rpc_error(None, PARSE_ERROR, "Parse error")
    return process_message(msg)


# --------------------------------------------------------------------------- #
# stdio loop
# --------------------------------------------------------------------------- #

def _write_message(stream: Any, message: Dict[str, Any]) -> None:
    # One line per message: separators without whitespace and no indent keeps the
    # output free of embedded newlines, as the stdio transport requires.
    stream.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n")
    stream.flush()


def serve(stdin: Any = None, stdout: Any = None) -> int:
    """Read JSON-RPC messages from stdin until EOF and answer on stdout."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    while True:
        line = stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        response = process_line(line)
        if response is not None:
            _write_message(stdout, response)
    return 0


def _configure_streams() -> None:
    """Force UTF-8 on the stdio pipe and plain \\n line endings on output."""
    stdin_reconfigure = getattr(sys.stdin, "reconfigure", None)
    if stdin_reconfigure is not None:
        try:
            stdin_reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass
    stdout_reconfigure = getattr(sys.stdout, "reconfigure", None)
    if stdout_reconfigure is not None:
        try:
            stdout_reconfigure(encoding="utf-8", errors="replace", newline="\n")
        except (ValueError, OSError):
            pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description=(
            "Agent Shield Lite MCP server: deterministic prompt-injection and "
            "secret-exfiltration scanner over stdio (8 rules, standard library only)."
        ),
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    parser.parse_args(argv)
    _configure_streams()
    try:
        return serve()
    except KeyboardInterrupt:
        return 0
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return 0


__all__ = [
    "LEGACY_VERSIONS",
    "MODERN_VERSIONS",
    "SERVER_NAME",
    "SUPPORTED_VERSIONS",
    "TOOLS",
    "VERSION",
    "LITE_ENGINE_VERSION",
    "main",
    "process_line",
    "process_message",
    "serve",
]
