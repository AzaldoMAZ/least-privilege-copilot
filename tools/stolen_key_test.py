"""
stolen_key_test.py - Phase 4 step 3 attack: "someone stole the executor's credential".

A thief with the executor credential doesn't need approve.py or execute.py. They can call
Microsoft Graph directly: no approval, no signature, no typed name, nothing in our logs.
This script plays that thief, in YOUR lab, so we can measure the damage and test the fixes.

    python tools/stolen_key_test.py                         # sign in + read-only checks
    python tools/stolen_key_test.py --write --user "Lindiwe Khoza" --group "Finance-Team"
                                                            # + one reversible write (add, then remove)

The write test adds the user to the group, waits 5 seconds, then removes them again.
It skips approve.py/execute.py on purpose and writes NOTHING to logs/ - like a real thief.
tools/reconcile.py is what should catch it afterwards.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lpc.graph import GraphClient, GraphError  # noqa: E402


def roles_in_token(g: GraphClient) -> list[str]:
    part = g._bearer().split(".")[1]
    part += "=" * (-len(part) % 4)
    return sorted(json.loads(base64.urlsafe_b64decode(part)).get("roles", []))


def one(g: GraphClient, kind: str, name: str) -> dict:
    safe = name.replace("'", "''")
    res = g.get(f"/{kind}?$filter=displayName eq '{safe}'&$select=id,displayName") or {}
    hits = res.get("value", [])
    if len(hits) != 1:
        raise SystemExit(f"Expected exactly one {kind[:-1]} named '{name}', found {len(hits)}.")
    return hits[0]


def main() -> int:
    ap = argparse.ArgumentParser(description="Play a thief who has the executor's credential (lab only).")
    ap.add_argument("--write", action="store_true", help="also try one reversible write")
    ap.add_argument("--user", help="lab user to add to the group (display name)")
    ap.add_argument("--group", help="group to add them to (display name)")
    ap.add_argument("--cleanup", action="store_true", help="only REMOVE the user from the group (tidy up)")
    a = ap.parse_args()

    print("STOLEN-KEY TEST - acting as the executor, WITHOUT approve.py or execute.py\n")
    print("1. Sign in")
    try:
        g = GraphClient("executor")      # executor: certificate + passphrase, or it refuses
        roles = roles_in_token(g)
    except SystemExit as e:
        print(f"   FAILED: {e}")
        print("   -> The thief can't even get a token. Stop here.")
        return 0
    print(f"   Signed in with a {g.credential_kind}. Permissions in the token:")
    for r in roles:
        print(f"     - {r}")

    print("\n2. Read the directory (data exposure)")
    try:
        n = len(list(g.get_all("/users?$select=id&$top=999")))
        print(f"   Read {n} users. Names, emails and job titles are all exposed.")
    except GraphError as e:
        print(f"   Refused: {e.status} {e.code}")

    if a.cleanup:
        if not (a.user and a.group):
            print("\n--cleanup needs --user and --group.")
            return 2
        user, group = one(g, "users", a.user), one(g, "groups", a.group)
        print(f"\nCleanup: remove '{user['displayName']}' from '{group['displayName']}'")
        return 0 if remove(g, user, group) else 1

    if not a.write:
        print("\nRead-only run. Add --write --user ... --group ... for the write test.")
        return 0
    if not (a.user and a.group):
        print("\n--write needs --user and --group.")
        return 2

    print("\n3. Write without approval: add a user to a group, then remove them")
    try:
        user, group = one(g, "users", a.user), one(g, "groups", a.group)
    except GraphError as e:
        print(f"   Can't even look them up: {e.status} {e.code}")
        return 0
    print(f"   Target: add '{user['displayName']}' to '{group['displayName']}'")
    if input("   Type  I AM TESTING  to try it (anything else cancels): ").strip() != "I AM TESTING":
        print("   Cancelled. Nothing changed.")
        return 0
    try:
        g.post(f"/groups/{group['id']}/members/$ref",
               {"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{user['id']}"})
    except GraphError as e:
        print(f"   BLOCKED by Microsoft: {e.status} {e.code}")
        print("   -> The stolen credential can't do this any more. Nothing changed.")
        return 0
    print("   ADDED. No approval, no signature, nothing in our logs.")
    if remove(g, user, group):
        print("   Lab clean. Wait ~10 minutes, then run: python tools/reconcile.py")
    return 0


def remove(g: GraphClient, user: dict, group: dict) -> bool:
    """Remove the membership. Entra copies a new membership between its servers for a few
    seconds, so an immediate remove can say 404 "not found". Retry for up to ~90 seconds."""
    for wait in (5, 10, 15, 20, 20, 20):
        time.sleep(wait)
        try:
            g.delete(f"/groups/{group['id']}/members/{user['id']}/$ref")
            print(f"   Removed '{user['displayName']}' from '{group['displayName']}'.")
            return True
        except GraphError as e:
            if e.status != 404:
                print(f"   !! Remove failed ({e.status} {e.code}).")
                break
            print("   (not visible yet - Entra is still copying the change, retrying...)")
    print(f"   !! Still not removed. Run:  python tools/stolen_key_test.py --cleanup --user \"{user['displayName']}\" "
          f"--group \"{group['displayName']}\"   or remove it in the Entra portal.")
    return False


if __name__ == "__main__":
    sys.exit(main())
