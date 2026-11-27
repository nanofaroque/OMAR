# Mock MCP tool servers. Standard library only: no dependencies to install.
FROM python:3.12-slim

WORKDIR /app
COPY tools ./tools

# Pick the server with the command, e.g. python -m tools.github
CMD ["python", "-m", "tools.github"]
