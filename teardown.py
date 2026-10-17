"""
teardown.py - roll back exactly what seed.py created (the rollback plan for Step 6).

    python teardown.py            # DRY RUN (default): shows what would be deleted
    python teardown.py --apply    # actually delete (asks you to type DELETE first)

How it stays safe:
  * It ONLY touches objects listed in seed_manifest.json: things seed.py itself created.
    Anything that existed before seeding (like the lab owner's admin account) is never touched.
  * Before deleting each object it re-checks that it still looks like a seeded object
    (users must carry the seeded companyName, groups must have the same name). If anything
    doesn't match, it skips that object instead of guessing. This is the "permission check
    before acting" idea.
  * Order matters: role assignments first, then groups, then users.
  * Deleted users and groups go to Entra's recycle bin (Deleted items) for 30 days, so even
    this rollback can be undone by restoring them.
  * Every action is logged to logs/seed_log.jsonl.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys

from lpc.graph import GraphClient, GraphError
from seeding import company as C

MANIFEST = "seed_manifest.json"
LOG_FILE = os.path.join("logs", "seed_log.jsonl")
ORDER = {"roleAssignment": 0, "group": 1, "user": 2}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def log(apply: bool, action: str, target: str, result: str, detail: str = "") -> None:
    os.makedirs("logs", exist_ok=True)
    entry = {"ts": now(), "mode": "apply" if apply else "dry-run", "action": action,
             "target": target, "result": result}
    if detail:
        entry["detail"] = detail
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"  {result:<13} {action:<22} {target}{('  (' + detail + ')') if detail else ''}")


def still_ours(g: GraphClient, item: dict) -> tuple[bool, str]:
    """Re-check the live object before deleting it."""
    try:
        if item["type"] == "user":
            u = g.get(f"/users/{item['id']}?$select=companyName,mailNickname") or {}
            ok = u.get("companyName") == C.COMPANY and u.get("mailNickname") == item["name"]
            return ok, "" if ok else "companyName/mailNickname no longer match"
        if item["type"] == "group":
            gr = g.get(f"/groups/{item['id']}?$select=displayName") or {}
            ok = gr.get("displayName") == item["name"]
            return ok, "" if ok else "group name no longer matches"
        if item["type"] == "roleAssignment":
            g.get(f"/roleManagement/directory/roleAssignments/{item['id']}")
            return True, ""
    except GraphError as e:
        if e.status == 404:
            return False, "already gone"
        return False, str(e)
    return False, "unknown type"


def main() -> int:
    ap = argparse.ArgumentParser(description="Delete exactly what seed.py created.")
    ap.add_argument("--apply", action="store_true", help="actually delete (default is a dry run)")
    args = ap.parse_args()

    if not os.path.exists(MANIFEST):
        print(f"No {MANIFEST} found: nothing recorded as seeded, so nothing to delete.")
        return 0
    with open(MANIFEST, encoding="utf-8") as f:
        manifest = json.load(f)
    items = sorted(manifest.get("created", []), key=lambda i: ORDER.get(i["type"], 9))

    g = GraphClient("seeder")
    if manifest.get("tenant_id") and manifest["tenant_id"] != g.tenant_id:
        print("Manifest belongs to a different tenant than .env. Refusing to continue.")
        return 1

    print(f"teardown.py - {'APPLY' if args.apply else 'DRY RUN (no changes)'}   objects in manifest: {len(items)}")
    if args.apply:
        if input("\nThis will DELETE every seeded object listed above.\nType DELETE to continue: ").strip() != "DELETE":
            print("Cancelled. Nothing was changed.")
            return 1

    path = {"user": "/users/", "group": "/groups/", "roleAssignment": "/roleManagement/directory/roleAssignments/"}
    deleted = would = skipped = failed = 0
    keep: list[dict] = []   # objects we did NOT delete and still need tracking
    for item in items:
        ok, why = still_ours(g, item)
        if not ok:
            log(args.apply, f"delete {item['type']}", item["name"], "skipped", why)
            skipped += 1
            if why != "already gone":
                keep.append(item)
            continue
        if not args.apply:
            log(False, f"delete {item['type']}", item["name"], "would_delete")
            would += 1
            continue
        try:
            g.delete(path[item["type"]] + item["id"])
            log(True, f"delete {item['type']}", item["name"], "deleted")
            deleted += 1
        except GraphError as e:
            log(True, f"delete {item['type']}", item["name"], "failed", str(e))
            failed += 1
            keep.append(item)

    if args.apply:
        stamp = f"{dt.datetime.now():%Y%m%d-%H%M%S}"
        archive = MANIFEST.replace(".json", f".torn-down-{stamp}.json")
        with open(archive, "w", encoding="utf-8") as f:      # full record of what was rolled back
            json.dump(manifest, f, indent=2)
        if keep:   # still-tracked leftovers stay in the manifest for review / another run
            manifest["created"] = keep
            with open(MANIFEST, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2)
            print(f"\n{len(keep)} object(s) kept in {MANIFEST} for manual review (see 'skipped'/'failed' above).")
        else:
            os.remove(MANIFEST)
        print(f"Rollback record archived as {archive}")
    if args.apply:
        print(f"\nDone. deleted={deleted} skipped={skipped} failed={failed}")
    else:
        print(f"\nDone (dry run). would_delete={would} skipped={skipped}. Run with --apply to delete.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
