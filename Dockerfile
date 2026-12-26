# Agent Shield Lite MCP - stdio MCP server, standard library only.
#
#   docker build -t agent-shield-mcp-lite .
#   docker run -i --rm agent-shield-mcp-lite
#
# The server needs no environment variables, no API key and no network.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY agent_shield_mcp_lite ./agent_shield_mcp_lite

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin app

USER app

CMD ["agent-shield-mcp-lite"]
