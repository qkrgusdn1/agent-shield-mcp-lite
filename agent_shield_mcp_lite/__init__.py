"""Agent Shield Lite MCP - a local stdio MCP server for the eight Lite rules.

    python -m agent_shield_mcp_lite      # run the stdio server
    agent-shield-mcp-lite                # same, after pip install

The scanner itself is the Agent Shield Lite engine (MIT, standard library only):

    from agent_shield_mcp_lite import scan_text, scan_email, rule_catalog
"""

from .engine import LITE_ENGINE_VERSION, rule_catalog, scan_email, scan_text
from .rules import RULES

__version__ = "0.1.0"

__all__ = [
    "LITE_ENGINE_VERSION",
    "RULES",
    "__version__",
    "rule_catalog",
    "scan_email",
    "scan_text",
]
