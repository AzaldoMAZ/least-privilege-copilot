"""
reconcile.py - did the executor change anything that WASN'T approved?

Microsoft's own audit log records every change lpc-executor makes, however it was made.
Our execution log records every change execute.py made after a signed approval.
This script puts the two side by side. Anything in Microsoft's log that has no matching
approved execution is reported as UNAPPROVED: someone used the executor outside the pipeline.

    python tools/reconcile.py              # last 7 days
    python tools/reconcile.py --days 30

Runs as the read-only collector (needs AuditLog.Read.All), so it can't be switched off by
whoever holds the executor's credential. Exit code 1 if anything unapproved is found.
Note: Microsoft's audit log can take a few minutes (sometimes ~15) to show a change.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lpc.graph import GraphClient  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXEC_LOG = ROOT / "logs" / "execution_log.jsonl"
RECON_LOG = ROOT / "logs" / "reconcile_log.jsonl"
WINDOW = timedelta(minutes=15)    # Microsoft's record must be within 15 min of our execution


def parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def our_executions() -> list[dict]:
    if not EXEC_LOG.exists():
        return []
    out = []
    for line in EXEC_LOG.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        if e.get("event") == "executed":
            out.append({"at": parse(e["at"]), "path": e["change"]["path"], "who": e["subject_name"],
                        "approved_by": e.get("approved_by")})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Match Microsoft's audit log against approved executions.")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--debug", action="store_true", help="show who made the audit records (no IDs)")
    a = ap.parse_args()

    load_dotenv()
    executor_app_id = os.getenv("EXECUTOR_CLIENT_ID", "").strip().lower()
    since = (datetime.now(timezone.utc) - timedelta(days=a.days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    g = GraphClient("collector")
    # Microsoft fills the "who did it" part of an audit record differently per activity:
    # sometimes the app ID, sometimes only the service principal ID or the display name.
    # Match on any of them.
    sp = (g.get(f"/servicePrincipals?$filter=appId eq '{executor_app_id}'&$select=id,displayName") or {}).get("value", [])
    sp_ids = {x["id"].lower() for x in sp}
    sp_names = {(x.get("displayName") or "").lower() for x in sp} | {"lpc-executor"}

    def by_executor(r: dict) -> bool:
        app = (r.get("initiatedBy") or {}).get("app") or {}
        return ((app.get("appId") or "").lower() == executor_app_id
                or (app.get("servicePrincipalId") or "").lower() in sp_ids
                or (app.get("displayName") or "").lower() in sp_names)

    everything = list(g.get_all(f"/auditLogs/directoryAudits?$filter=activityDateTime ge {since}"))
    audits = [r for r in everything if by_executor(r)]
    if a.debug:
        from collections import Counter
        who = Counter()
        for r in everything:
            ib = r.get("initiatedBy") or {}
            app, user = ib.get("app") or {}, ib.get("user") or {}
            who[f"app={app.get('displayName')} appId={'set' if app.get('appId') else 'none'} "
                f"spId={'set' if app.get('servicePrincipalId') else 'none'} user={user.get('userPrincipalName')}"] += 1
        print(f"[debug] {len(everything)} audit records in the window. Who made them:")
        for k, n in who.most_common(15):
            print(f"  {n:4}  {k}")
        print()
    ours = our_executions()

    print(f"reconcile.py - changes made by lpc-executor in the last {a.days} day(s)\n")
    if not audits:
        print("Microsoft's audit log shows no changes by lpc-executor. (Very recent changes can take ~15 min.)")
        return 0

    unapproved = 0
    with RECON_LOG.open("a", encoding="utf-8") as log:
        for r in sorted(audits, key=lambda x: x["activityDateTime"]):
            when = parse(r["activityDateTime"])
            targets = [t for t in (r.get("targetResources") or []) if t.get("id")]
            names = ", ".join(t.get("displayName") or t.get("userPrincipalName") or t["id"][:8] for t in targets)
            match = next((e for e in ours if abs(when - e["at"]) <= WINDOW
                          and any(t["id"] in e["path"] for t in targets)), None)
            status = "APPROVED  " if match else "UNAPPROVED"
            unapproved += 0 if match else 1
            extra = f"(signed approval by {match['approved_by']})" if match else "!! no signed approval matches this change"
            print(f"{status}  {when:%Y-%m-%d %H:%M} UTC  {r['activityDisplayName']}: {names}")
            print(f"            {extra}")
            log.write(json.dumps({"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                  "audit_id": r.get("id"), "activity": r["activityDisplayName"],
                                  "at": r["activityDateTime"], "targets": [t["id"] for t in targets],
                                  "result": "approved" if match else "unapproved"}) + "\n")

    print(f"\n{len(audits)} change(s) by lpc-executor: {len(audits) - unapproved} approved, {unapproved} UNAPPROVED.")
    if unapproved:
        print("Someone used the executor outside approve.py/execute.py. Treat its credential as stolen:")
        print("  remove its certificate in Entra, make a new one, and check what changed.")
    return 1 if unapproved else 0


if __name__ == "__main__":
    sys.exit(main())
