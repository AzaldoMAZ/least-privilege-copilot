"""
show_access.py - show who REALLY is in a group, and how (read-only, offline).

    python tools/show_access.py "Finance-Payments-Approve"

Reads the latest snapshot and compares direct members with effective members
(groups inside groups unpacked). It never talks to Microsoft.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lpc import db  # noqa: E402
from lpc.access import Snapshot  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        print('Usage: python tools/show_access.py "<group name>"')
        return 2
    con = db.connect()
    sid = db.latest_snapshot(con)
    if sid is None:
        print("No complete snapshot yet. Run:  python collect.py")
        return 1
    s = Snapshot(con, sid)
    name = sys.argv[1]
    gid = s.group_by_name.get(name)
    if not gid:
        print(f"No group called '{name}' in snapshot #{sid}.")
        return 1

    direct = s.members.get(gid, [])
    print(f"Snapshot #{sid} · group: {name}\n")
    print(f"DIRECT members ({len(direct)}):")
    for mid, kind in sorted(direct, key=lambda m: s.name(m[0])):
        print(f"  {s.name(mid):<30} {kind}")

    eff = s.effective_members(gid)
    print(f"\nEFFECTIVE users ({len(eff)}), with the path that gives them access:")
    for uid, path in sorted(eff.items(), key=lambda kv: s.name(kv[0])):
        tag = "direct" if len(path) == 1 else "NESTED"
        job = s.users.get(uid, {}).get("job_title") or ""
        print(f"  {tag:<7} {s.name(uid):<22} {job:<22} {s.path_text(uid, path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
