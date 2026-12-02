"""Scan the repository for hardcoded secrets.

This is the machine-checkable evidence for acceptance criterion 4. It scans
every .py / .md / .env.example file with a set of regular expressions and
exits non-zero if any suspicious literal is found. Run it from the repo root:

  python scripts/check_no_hardcoded_secrets.py

Exit code 0 => no findings (prints a summary and the hit count 0).
Exit code 1 => findings exist (prints file:line and a regex label).

IMPORTANT: the patterns below are *detectors*, not keys. They intentionally
contain shapes such as ghp_ followed by zero-width-safe wildcards, so the file
itself never embeds a real token. The scanner also skips itself and any file
declared as a fake fixture path (tests/fixtures/), which is where the reverse
control lives.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


SCAN_SUFFIXES = {".py", ".md", ".example"}
SCAN_NAMES = {".env.example"}

# Each entry: (label, compiled regex). Detectors only; no real secret here.
PATTERNS = [
    # Stripe-style sk_live keys
    ("stripe_live_key", re.compile(r"sk_live_[0-9A-Za-z]{16,}")),
    # GitHub classic tokens
    ("github_token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    # AWS access key id
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    # PEM private key blocks
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    # Platform key prefix used by this project (ClawHunt)
    ("platform_cph_key", re.compile(r"cph_[0-9A-Za-z]{24,}")),
    # A literal base64 32-byte master key assigned in code (heuristic):
    # e.g. MASTER_KEY = "....44 base64 chars...."
    ("hardcoded_master_key", re.compile(r"(?i)(master|secret|hmac)[_a-z]*key\s*=\s*.{0,3}[A-Za-z0-9+/]{43}=")),
]

ALLOWLIST_PATHS = {
    "scripts/check_no_hardcoded_secrets.py",  # this detector file
}


def iter_files(root: Path):
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel in ALLOWLIST_PATHS:
            continue
        if ".git" in path.parts:
            continue
        if path.suffix in SCAN_SUFFIXES or path.name in SCAN_NAMES:
            yield rel, path


def scan(root: Path, include_fixtures: bool = True):
    findings = []
    scanned = 0
    for rel, path in iter_files(root):
        # Reverse-control fixtures are expected to contain a fake secret.
        if not include_fixtures and ("fixtures" in path.parts or "reverse_control" in rel):
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = path.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(text.splitlines(), start=1):
            for label, rx in PATTERNS:
                if rx.search(line):
                    findings.append((rel, i, label, line.strip()[:120]))
    return scanned, findings


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--exclude-fixtures", action="store_true",
                        help="skip reverse-control fixture files")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    scanned, findings = scan(root, include_fixtures=not args.exclude_fixtures)
    print("scanned_files=%d findings=%d" % (scanned, len(findings)))
    for rel, line_no, label, snippet in findings:
        print("HIT %s:%d [%s] %s" % (rel, line_no, label, snippet))
    if findings:
        print("RESULT: FAIL (hardcoded secrets found)")
        return 1
    print("RESULT: PASS (no hardcoded secrets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
