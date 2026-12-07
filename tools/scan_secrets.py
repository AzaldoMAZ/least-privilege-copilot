"""
scan_secrets.py - stop secrets and private identifiers before they reach Git.

Runs as a git pre-commit hook (see install_hook.py). It scans the files you are
about to commit and blocks the commit if it finds something that looks like:

  * an Entra ID (Azure AD) client secret
  * a GitHub token
  * an Anthropic API key (sk-ant-...)
  * a private key block
  * a password / secret / token assigned in code or config
  * a tenant ID written next to the word "tenant"
  * a personal email address or a real *.onmicrosoft.com domain

It never prints the full matched value, only a masked preview, so the tool
that prevents leaks can't become a leak itself.

Usage:
  python tools/scan_secrets.py            # scan staged files (what the hook does)
  python tools/scan_secrets.py --all      # scan every file tracked by git
  python tools/scan_secrets.py FILE ...   # scan specific files
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

# Each rule: (name, compiled regex). Group 1 (if present) is the value to judge.
RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "Entra ID client secret",
        # Entra client secrets look like: 3 chars + digit + "Q~" + ~31-34 chars
        re.compile(r"(?<![A-Za-z0-9_~.\-])([A-Za-z0-9_~.\-]{3}\dQ~[A-Za-z0-9_~.\-]{31,34})"),
    ),
    (
        "GitHub token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    ),
    (
        "Private key block",
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)"),
    ),
    (
        "Anthropic API key",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})"),
    ),
    (
        "Secret/password/token assignment",
        re.compile(
            r"(?i)\b(?:client[_-]?secret|secret|password|passwd|pwd|token|api[_-]?key)\b"
            r"\s*[:=]\s*['\"]?([^\s'\"#,]{8,})"
        ),
    ),
    (
        "Tenant ID",
        re.compile(
            r"(?i)tenant[_-]?id\s*[:=]\s*['\"]?"
            r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        ),
    ),
    (
        "Personal email address",
        re.compile(r"\b([A-Za-z0-9._%+\-]+@(?:gmail|icloud|outlook|hotmail|live|yahoo)\.com)\b", re.I),
    ),
    (
        "Real .onmicrosoft.com domain",
        re.compile(r"\b([A-Za-z0-9\-]+\.onmicrosoft\.com)\b", re.I),
    ),
]

# Obvious placeholders are allowed (for example in .env.example and docs).
PLACEHOLDER_HINTS = (
    "your", "example", "placeholder", "changeme", "xxxx", "<", "${", "dummy",
    "fake", "redacted", "contoso", "fabrikam", "tenant-id", "client-id",
)
# Files that are allowed to mention the patterns themselves.
SKIP_FILES = {"tools/scan_secrets.py"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".ico", ".zip", ".db", ".sqlite"}


def is_placeholder(value: str) -> bool:
    low = value.lower()
    # Code that *loads* a secret (os.getenv(...), settings["x"], func()) is not a secret.
    if any(ch in value for ch in "()[]{}") or "getenv" in low or "environ" in low:
        return True
    if set(low) <= {"x", "-", "0", "*", "."}:
        return True
    return any(hint in low for hint in PLACEHOLDER_HINTS)


def mask(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return value[:3] + "*" * (len(value) - 5) + value[-2:]


def git_lines(*args: str) -> list[str]:
    out = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    return [line for line in out.stdout.splitlines() if line.strip()]


def files_to_scan(argv: list[str]) -> list[str]:
    if "--all" in argv:
        return git_lines("ls-files")
    named = [a for a in argv if not a.startswith("--")]
    if named:
        return named
    # Staged files that are Added, Copied or Modified (deleted files have nothing to scan)
    return git_lines("diff", "--cached", "--name-only", "--diff-filter=ACM")


def scan_file(path: str) -> list[tuple[int, str, str]]:
    findings: list[tuple[int, str, str]] = []
    p = Path(path)
    if path.replace("\\", "/") in SKIP_FILES or p.suffix.lower() in BINARY_SUFFIXES or not p.is_file():
        return findings
    try:
        text = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    for lineno, line in enumerate(text.splitlines(), start=1):
        for name, pattern in RULES:
            for match in pattern.finditer(line):
                value = match.group(1) if match.groups() else match.group(0)
                if not is_placeholder(value):
                    findings.append((lineno, name, mask(value)))
    return findings


def main(argv: list[str]) -> int:
    files = files_to_scan(argv)
    total = 0
    for path in files:
        for lineno, name, preview in scan_file(path):
            total += 1
            print(f"  BLOCKED  {path}:{lineno}  {name}  ->  {preview}")
    if total:
        print(f"\nscan_secrets: {total} possible secret(s) or private identifier(s) found. Commit blocked.")
        print("Move real values into .env (which Git ignores) or replace them with placeholders.")
        return 1
    print(f"scan_secrets: {len(files)} file(s) checked, nothing found.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
