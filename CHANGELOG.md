# Changelog

## 0.1.0 - 2026-12-26

First release.

- stdio MCP server (`agent-shield-mcp-lite`) with three tools: `scan_text`, `scan_email`, `list_rules`.
- Eight deterministic rules from the MIT-licensed Agent Shield Lite engine 0.1.1 (vendored, standard library only).
- Dual-era protocol support: legacy `initialize` handshake (2024-11-05 through 2025-11-25) and modern per-request metadata with `server/discover` (2026-07-28).
- Dockerfile (`python:3.12-slim`, non-root user), `glama.json`, `server.json` (Official MCP Registry), CI on Python 3.9 / 3.12 / 3.13.
