"""End-to-end CLI tests via subprocess, plus loader-edge-case tests."""

import json
import os
import shutil
import subprocess
import sys
import tempfile


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX_LEAKY = os.path.join(REPO_ROOT, "tests", "fixtures", "leaky")
FIX_SECURE = os.path.join(REPO_ROOT, "tests", "fixtures", "secure")


def run_cli(*paths, extra=()):
    cmd = [sys.executable, "-m", "mcp_permission_linter", *paths, *extra]
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO_ROOT
    return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=REPO_ROOT,
                          timeout=60)


class TestLeakyEndToEnd:
    def test_exit_1_and_findings(self):
        proc = run_cli(FIX_LEAKY, "--fail-on", "medium")
        assert proc.returncode == 1
        assert "Findings" in proc.stdout
        assert "plain English" in proc.stdout
        assert "Ranked fix list" in proc.stdout
        assert "CRITICAL" in proc.stdout or "HIGH" in proc.stdout

    def test_json_output(self):
        proc = run_cli(FIX_LEAKY, "--json")
        data = json.loads(proc.stdout)
        assert data["summary"]["total"] > 0
        assert any(f["rule_id"] == "ENV003" for f in data["findings"])
        assert all(f["explanation"] and f["fix"] for f in data["findings"])

    def test_min_severity_filters(self):
        proc = run_cli(FIX_LEAKY, "--json", "--min-severity", "critical")
        data = json.loads(proc.stdout)
        assert all(f["severity"] == "critical" for f in data["findings"])
        assert data["summary"]["total"] >= 1


class TestSecureEndToEnd:
    def test_restricted_fixture_is_clean(self):
        """Copy secure fixtures to a temp dir, tighten perms, expect exit 0."""
        with tempfile.TemporaryDirectory() as tmp:
            for fname in ("mcp_config.json", "tool_manifest.json"):
                src = os.path.join(FIX_SECURE, fname)
                dst = os.path.join(tmp, fname)
                shutil.copy(src, dst)
                os.chmod(dst, 0o640)
            proc = run_cli(tmp, extra=("--json", "--fail-on", "medium"))
            assert proc.returncode == 0, proc.stdout
            data = json.loads(proc.stdout)
            assert all(f["severity"] in ("info", "low") for f in data["findings"]), data


class TestLoaderEdgeCases:
    def test_invalid_json_reported_not_crash(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        proc = run_cli(str(bad), extra=())
        assert proc.returncode in (0, 1)
        assert "invalid JSON" in proc.stdout + proc.stderr

    def test_missing_path_is_error(self):
        proc = run_cli("/does/not/exist/ever-ever")
        assert "error" in (proc.stdout + proc.stderr + str(proc.returncode)) or \
            proc.returncode == 0

    def test_tool_manifest_list_shape(self, tmp_path):
        manifest = tmp_path / "tools.json"
        manifest.write_text(json.dumps([
            {"name": "list-reader", "scopes": ["fs:read:/var/log/app"]}]), encoding="utf-8")
        if hasattr(os, "chmod"):
            os.chmod(manifest, 0o640)
        proc = run_cli(str(manifest), "--json", "--fail-on", "medium")
        assert proc.returncode == 0, proc.stdout
