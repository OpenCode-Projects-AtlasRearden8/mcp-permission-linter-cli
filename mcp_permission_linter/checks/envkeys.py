"""Env-var checks: spot variables that look like credentials."""

import re

from ..common import is_placeholder, looks_like_live_secret, mask_secret
from ..models import Finding, CRITICAL, HIGH, LOW

KEYNAME_RE = re.compile(
    r"(api[_-]?key|apikey|secret|token|password|passwd|pwd|credential"
    r"|auth|private[_-]?key|access[_-]?key|bearer|session[_-]?id)",
    re.IGNORECASE,
)


def scan(servers, findings):
    for server in servers:
        _scan_env(server, server.env, server.config_file, server.locator, findings)
        for tool in server.tools:
            _scan_env(server, tool.env, tool.config_file or server.config_file,
                      tool.locator, findings)


def _scan_env(server, env, config_file, locator, findings):
    for name, value in sorted(env.items()):
        if not KEYNAME_RE.search(str(name)):
            continue
        value = str(value)
        if is_placeholder(value):
            findings.append(Finding(
                rule_id="ENV001",
                severity=LOW,
                title="Placeholder credential value",
                file=config_file,
                path=f"{locator}.env.{name}",
                detail=f"'{name}' holds a placeholder, not a real secret",
                explanation=(
                    f"'{name}' is shaped like a credential but currently holds a "
                    "placeholder. That is actually the safe state — this is just a "
                    "reminder to keep filling it in securely when the time comes."),
                fix=(
                    "Leave it as a placeholder until needed. When you fill it in, keep "
                    "the real value out of config files (use your machine's secret "
                    "manager, or a file that git never sees)."),
            ))
            continue
        if looks_like_live_secret(value):
            critical = any(value.strip().startswith(p) for p in
                           ("sk-", "pk-", "rk-", "ghp_", "gho_", "ghu_", "ghs_",
                            "github_pat_", "AKIA", "ASIA", "xoxb-", "xoxp-", "AIza", "hf_"))
            severity = CRITICAL if critical else HIGH
            rule = "ENV003" if critical else "ENV002"
            hint = "and matches a known credential format" if critical else ""
            findings.append(Finding(
                rule_id=rule,
                severity=severity,
                title="Config file looks like it contains a live secret",
                file=config_file,
                path=f"{locator}.env.{name}",
                detail=f"'{name}' holds a value starting with '{mask_secret(value)}' {hint}".strip(),
                explanation=(
                    f"'{name}' looks like a real credential stored right in this config "
                    "file. Config files get copied, synced, and backed up; secrets in "
                    "them leak more often than you would think. (This linter only shows "
                    "a masked hint, never the raw value.)"),
                fix=(
                    f"Move '{name}' out of the config: use env-var indirection like "
                    "\"myKey\": \"${MY_API_KEY}\", your OS keychain, or a skipped-in-git "
                    "dotfile. Then rotate the exposed value — treat it as already leaked."),
            ))
