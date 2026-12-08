"""
engine.py - run the risk engine on the latest snapshot (Phase 2).

    python engine.py

Reads data/tenant.db (written by collect.py) and policy.toml. Runs the six detectors in
lpc/rules.py and writes data/findings.json (git-ignored: it contains object IDs).
It never talks to Microsoft and never changes anything.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tomllib

from lpc import db
from lpc.access import Snapshot
from lpc.rules import run_all

POLICY = "policy.toml"
OUT = os.path.join("data", "findings.json")


def main() -> int:
    with open(POLICY, "rb") as f:
        policy = tomllib.load(f)
    con = db.connect()              # also loads .env (for LAB_OWNER_OBJECT_IDS)
    sid = db.latest_snapshot(con)
    if sid is None:
        print("No complete snapshot yet. Run:  python collect.py")
        return 1

    if not os.getenv(policy["roles"]["exempt"]["env_variable"], "").strip():
        print(f"Warning: {policy['roles']['exempt']['env_variable']} is empty in .env, so the lab owner's "
              "Global Admin will be reported as a finding.\n")

    s = Snapshot(con, sid)
    findings = run_all(s, policy)

    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "snapshot_id": sid,
        "policy_version": policy["meta"]["version"],
        "findings": [f.to_dict() for f in findings],
        "coverage_gaps": policy.get("coverage_gaps", []),
    }
    os.makedirs("data", exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"engine.py - snapshot #{sid}: {len(findings)} finding(s)\n")
    print(f"  {'SEVERITY':<9} {'RULE':<20} {'WHO / WHAT':<24} TITLE")
    for x in findings:
        print(f"  {x.severity:<9} {x.rule:<20} {x.subject_name[:23]:<24} {x.title}")
        if x.path:
            print(f"  {'':<9} {'':<20} {'':<24} path: {x.path}")
    print("\nNot assessed (coverage gaps):")
    for g in policy.get("coverage_gaps", []):
        print(f"  - {g['area']}: {g['reason']}")
    from lpc.risk_catalog import BUILT, CATALOG
    print(f"\nRisk catalog: {len(BUILT)} of {len(CATALOG)} known identity risks are checked today "
          f"(the rest are planned). See: python tools/catalog.py")
    print(f"\nFull detail (evidence, assumptions, not checked) written to {OUT}. Nothing was changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
