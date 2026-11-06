"""Tests for config file permission checks (world-readable / world-writable)."""

import os
import shutil
import tempfile

import pytest


FIX_SECURE_CONFIG = os.path.join(
    os.path.dirname(__file__), "fixtures", "secure", "mcp_config.json")


def _make_scan(tmp_path, mode):
    """Copy the secure fixture into a temp dir with the given permissions."""
    target = tmp_path / "mcp_config.json"
    shutil.copy(FIX_SECURE_CONFIG, target)
    os.chmod(target, mode)
    return str(target)


@pytest.fixture
def scan_paths():
    from mcp_permission_linter.checks import run_checks
    from mcp_permission_linter.models import Server

    def _scan(paths):
        servers, tools, errors = [], [], []
        from mcp_permission_linter.loader import collect_servers_and_tools
        servers, tools, errors = collect_servers_and_tools(paths)
        server_like = list(servers) + [Server(name="t", config_file="", locator="",
                                              tools=[tool]) for tool in tools]
        return run_checks(server_like, paths)
    return _scan


class TestFilePermissions:
    def test_world_readable_flagged(self, tmp_path, scan_paths):
        target = _make_scan(tmp_path, 0o644)
        findings = scan_paths([target])
        hits = [f for f in findings if f.rule_id == "CPERM001"]
        assert hits and hits[0].severity == "medium"

    def test_world_writable_flagged_high(self, tmp_path, scan_paths):
        target = _make_scan(tmp_path, 0o666)
        findings = scan_paths([target])
        hits = [f for f in findings if f.rule_id == "CPERM002"]
        assert hits and hits[0].severity == "high"

    def test_restricted_file_not_flagged(self, tmp_path, scan_paths):
        target = _make_scan(tmp_path, 0o640)
        findings = scan_paths([target])
        assert not [f for f in findings if f.rule_id.startswith("CPERM")]

    def test_directory_input_finds_files(self, tmp_path, scan_paths):
        mode_file = _make_scan(tmp_path, 0o644)
        findings = scan_paths([str(tmp_path)])
        assert any(f.rule_id == "CPERM001" and f.file == mode_file for f in findings)
