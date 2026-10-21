"""
inspect_db.py - look inside the latest snapshot in plain tables (read-only, offline).

    python tools/inspect_db.py

It doesn't talk to Microsoft at all. It reads data/tenant.db (or DB_PATH) and prints a few
views of the raw data, so you can SEE what the collector captured. It doesn't judge
anything: deciding what's risky is the Phase 2 engine's job.
"""

from __future__ import annotations

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lpc import db  # noqa: E402


def table(title: str, rows: list, cols: list[str]) -> None:
    print(f"\n{title}")
    if not rows:
        print("  (none)")
        return
    widths = [max(len(c), *(len(str(r[i] if r[i] is not None else "")) for r in rows)) for i, c in enumerate(cols)]
    print("  " + "  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("  " + "  ".join("-" * w for w in widths))
    for r in rows:
        print("  " + "  ".join(str(v if v is not None else "").ljust(w) for v, w in zip(r, widths)))


def main() -> int:
    con = db.connect()
    sid = db.latest_snapshot(con)
    if sid is None:
        print("No complete snapshot yet. Run:  python collect.py")
        return 1
    snap = con.execute("SELECT * FROM snapshots WHERE snapshot_id=?", (sid,)).fetchone()
    print(f"Snapshot #{sid}  provider={snap['provider']}  collected {snap['finished_at']}  by {snap['collected_by']}")

    table("Rows per table", [(t, con.execute(f"SELECT count(*) FROM {t} WHERE snapshot_id=?", (sid,)).fetchone()[0])
                             for t in db.TABLES], ["table", "rows"])

    table("Who holds an admin role", con.execute("""
        SELECT r.display_name, coalesce(i.display_name, sp.display_name, a.principal_id), i.job_title
        FROM role_assignments a JOIN roles r ON r.role_id=a.role_id AND r.snapshot_id=a.snapshot_id
        LEFT JOIN identities i ON i.object_id=a.principal_id AND i.snapshot_id=a.snapshot_id
        LEFT JOIN service_principals sp ON sp.object_id=a.principal_id AND sp.snapshot_id=a.snapshot_id
        WHERE a.snapshot_id=? ORDER BY 1, 2""", (sid,)).fetchall(), ["role", "holder", "job title"])

    table("Direct members of Finance-Payments-Approve", con.execute("""
        SELECT coalesce(i.display_name, g2.display_name, m.member_id), m.member_kind
        FROM memberships m JOIN groups g ON g.object_id=m.group_id AND g.snapshot_id=m.snapshot_id
        LEFT JOIN identities i ON i.object_id=m.member_id AND i.snapshot_id=m.snapshot_id
        LEFT JOIN groups g2 ON g2.object_id=m.member_id AND g2.snapshot_id=m.snapshot_id
        WHERE m.snapshot_id=? AND g.display_name='Finance-Payments-Approve' ORDER BY 2, 1""", (sid,)).fetchall(),
          ["member", "kind"])

    table("Permissions granted to our own apps", con.execute("""
        SELECT sp.display_name, p.resource_name, p.permission
        FROM app_permissions p JOIN service_principals sp ON sp.object_id=p.sp_id AND sp.snapshot_id=p.snapshot_id
        WHERE p.snapshot_id=? ORDER BY 1, 3""", (sid,)).fetchall(), ["app", "API", "permission"])

    table("App owners", con.execute("""
        SELECT a.display_name, coalesce(i.display_name, o.owner_id), i.job_title
        FROM app_owners o JOIN apps a ON a.object_id=o.app_object_id AND a.snapshot_id=o.snapshot_id
        LEFT JOIN identities i ON i.object_id=o.owner_id AND i.snapshot_id=o.snapshot_id
        WHERE o.snapshot_id=? ORDER BY 1""", (sid,)).fetchall(), ["app", "owner", "job title"])

    today = dt.datetime.now(dt.timezone.utc)
    creds = []
    for r in con.execute("""SELECT a.display_name, c.kind, c.name, c.expires_at FROM app_credentials c
                            JOIN apps a ON a.object_id=c.app_object_id AND a.snapshot_id=c.snapshot_id
                            WHERE c.snapshot_id=? ORDER BY c.expires_at""", (sid,)):
        end = dt.datetime.strptime(r[3][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc) if r[3] else None
        creds.append((r[0], r[1], r[2], r[3][:10] if r[3] else "", (end - today).days if end else ""))
    table("App credentials (metadata only, no values)", creds, ["app", "kind", "name", "expires", "days left"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
