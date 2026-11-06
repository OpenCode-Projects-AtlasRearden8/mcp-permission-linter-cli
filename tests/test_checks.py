"""Unit tests for the individual check rules."""

import os

import pytest


FIX_LEAKY_CONFIG = os.path.join(
    os.path.dirname(__file__), "fixtures", "leaky", "mcp_config.json")
FIX_LEAKY_TOOL = os.path.join(
    os.path.dirname(__file__), "fixtures", "leaky", "tool_manifest.json")
FIX_SECURE_CONFIG = os.path.join(
    os.path.dirname(__file__), "fixtures", "secure", "mcp_config.json")
FIX_SECURE_TOOL = os.path.join(
    os.path.dirname(__file__), "fixtures", "secure", "tool_manifest.json")


def rules(findings):
    return {f.rule_id for f in findings}


class TestWildcardFilesystemScopes:
    def test_wildcard_read_scope_flagged(self, scan_paths):
        findings, errors = scan_paths([FIX_LEAKY_CONFIG])
        assert not errors
        assert any(f.rule_id == "CFS001" and "/**" in f.detail for f in findings)

    def test_wildcard_in_args_flagged(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        assert any(f.rule_id == "CFS001" and "/" in f.detail for f in findings)

    def test_root_scope_info(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        assert any(f.rule_id == "CFS005" for f in findings)

    def test_secure_has_no_wildcard_findings(self, scan_paths):
        findings, errors = scan_paths([FIX_SECURE_CONFIG])
        assert not errors
        assert not [f for f in findings if f.rule_id == "CFS001"]


class TestWriteOutsideAllowlist:
    def test_outside_allowlist_flagged(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        hit = [f for f in findings if f.rule_id == "CFS002"]
        assert hit and "~/Documents/**" in hit[0].detail

    def test_tool_manifest_write_flagged(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_TOOL])
        assert any(f.rule_id == "CFS002" and "/etc/systemd" in f.detail
                   for f in findings)

    def test_no_allowlist_flagged(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        assert any(f.rule_id == "CFS003" for f in findings)

    def test_in_allowlist_not_flagged(self, scan_paths):
        findings, _ = scan_paths([FIX_SECURE_CONFIG])
        assert not [f for f in findings if f.rule_id == "CFS002"]


class TestNetworkInStdio:
    def test_hidden_curl_flagged_high(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        hits = [f for f in findings if f.rule_id == "NET002"]
        assert hits and any("curl" in h.detail for h in hits)
        assert all(h.severity == "high" for h in hits)

    def test_hidden_wget_flagged_high(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        assert any("wget" in f.detail for f in findings if f.rule_id == "NET002")

    def test_declared_network_is_info(self, scan_paths):
        findings, _ = scan_paths([FIX_SECURE_CONFIG])
        net_findings = [f for f in findings if f.rule_id in ("NET001", "NET002")]
        assert all(f.severity == "info" for f in net_findings)

    def test_secure_has_no_hidden_network(self, scan_paths):
        findings, _ = scan_paths([FIX_SECURE_CONFIG])
        assert not [f for f in findings if f.rule_id == "NET002"]

    def test_network_facing_tool_medium(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_TOOL])
        assert any(f.rule_id == "NET003" and f.severity == "medium" for f in findings)


class TestCredentialShapedEnv:
    def test_live_api_key_critical(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        hit = [f for f in findings if f.rule_id == "ENV003"]
        assert hit and hit[0].severity == "critical"
        assert "API_KEY" in hit[0].path

    def test_generic_password_high(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        hits = [f for f in findings if f.rule_id == "ENV002"]
        assert hits and any("DB_PASSWORD" in h.path for h in hits)

    def test_github_token_flagged(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_TOOL])
        assert any(f.rule_id == "ENV003" and "DEPLOY_TOKEN" in f.path
                   for f in findings)

    def test_placeholder_is_low_only(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        hits = [f for f in findings if f.rule_id == "ENV001"]
        assert hits and all(h.severity == "low" for h in hits)

    def test_secret_never_printed_raw(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG])
        blob = " ".join(f.detail for f in findings)
        assert "9f2Xc7Wq1wBe8NvT3YhZ6mLqKd0PpR5aUeBvCxGzOnMhTrmSlK" not in blob

    def test_placeholder_env_low_in_secure(self, scan_paths):
        findings, _ = scan_paths([FIX_SECURE_CONFIG])
        assert all(f.severity in ("info", "low")
                   or f.rule_id.startswith("CPERM") for f in findings)


class TestEveryFindingHasExplanationAndFix:
    def test_explanations_present(self, scan_paths):
        findings, _ = scan_paths([FIX_LEAKY_CONFIG, FIX_LEAKY_TOOL])
        assert findings
        for f in findings:
            assert f.explanation
            assert f.fix
            assert f.severity in ("critical", "high", "medium", "low", "info")
