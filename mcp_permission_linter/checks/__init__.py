"""Check registry: every scan function, in the order it should run."""

from . import envkeys, fileperms, filesystem, network

CHECKS = [
    ("Filesystem scopes", filesystem.scan),
    ("Network reachability", network.scan),
    ("Credential-shaped env vars", envkeys.scan),
    ("Config file permissions", fileperms.scan),
]


def run_checks(servers, paths):
    findings = []
    for _, check in CHECKS:
        if check is fileperms.scan:
            check(paths, findings)
        else:
            check(servers, findings)
    return dedupe(findings)


def dedupe(findings):
    seen = set()
    out = []
    for f in findings:
        key = (f.rule_id, f.file, f.path, f.detail)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
