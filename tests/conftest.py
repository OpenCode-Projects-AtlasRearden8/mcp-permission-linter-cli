"""Shared test helpers: wrap standalone tools the way the CLI does."""

import pytest

from mcp_permission_linter.checks import run_checks
from mcp_permission_linter.loader import collect_servers_and_tools
from mcp_permission_linter.models import Server


@pytest.fixture
def scan_paths():
    """Scan paths through the loader + all checks, like cli.main does."""
    def _scan(paths):
        servers, tools, errors = collect_servers_and_tools(paths)
        server_like = list(servers)
        for tool in tools:
            server_like.append(Server(
                name=tool.name, config_file=tool.config_file, locator=tool.locator,
                tools=[tool]))
        findings = run_checks(server_like, paths)
        findings.sort(key=lambda f: f.severity)
        return findings, errors
    return _scan


@pytest.fixture
def fixtures_dir():
    import os
    return os.path.join(os.path.dirname(__file__), "fixtures")
