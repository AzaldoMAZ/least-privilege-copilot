"""
install_hook.py - install scan_secrets.py as a git pre-commit hook.

Git hooks live in .git/hooks/, which is NOT uploaded to GitHub. That means
every fresh clone has to run this once:

    python tools/install_hook.py

After that, every `git commit` runs the scanner first and is blocked if it
finds a secret. (You *can* skip a hook with `git commit --no-verify`, which is
why GitHub's own secret scanning is turned on as a second layer.)
"""

from pathlib import Path
import stat
import subprocess
import sys

HOOK = """#!/bin/sh
# Installed by tools/install_hook.py - blocks commits that contain secrets.
if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi
exec "$PY" tools/scan_secrets.py
"""


def main() -> int:
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False
    ).stdout.strip()
    if not top:
        print("Run this from inside the git repository.")
        return 1
    hook_path = Path(top) / ".git" / "hooks" / "pre-commit"
    hook_path.write_text(HOOK, encoding="utf-8", newline="\n")
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IEXEC)
    print(f"Pre-commit secret scanner installed at {hook_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
