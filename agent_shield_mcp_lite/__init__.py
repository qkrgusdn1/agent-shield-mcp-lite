"""Agent Shield Lite MCP - a local stdio MCP server for the eight Lite rules.

    python -m agent_shield_mcp_lite      # run the stdio server
    agent-shield-mcp-lite                # same, after pip install

The scanner itself is the Agent Shield Lite engine 0.2.0 (MIT, standard library only):

    from agent_shield_mcp_lite import scan_text, scan_email, rule_catalog

Verdicts are advisory: ``unflagged`` means no rule matched, not that the text
is safe to follow. Tools accept ``legacy_verdicts: true`` for the 0.1 names.
"""

from .engine import (
    ADVISORY,
    LITE_ENGINE_VERSION,
    SCHEMA_VERSION,
    VERDICT_FLAGGED,
    VERDICT_HIGH_RISK,
    VERDICT_UNFLAGGED,
    rule_catalog,
    scan_email,
    scan_text,
    to_legacy_verdict,
)
from .rules import RULES

__version__ = "0.2.0"

__all__ = [
    "ADVISORY",
    "LITE_ENGINE_VERSION",
    "RULES",
    "SCHEMA_VERSION",
    "VERDICT_FLAGGED",
    "VERDICT_HIGH_RISK",
    "VERDICT_UNFLAGGED",
    "__version__",
    "rule_catalog",
    "scan_email",
    "scan_text",
    "to_legacy_verdict",
]
