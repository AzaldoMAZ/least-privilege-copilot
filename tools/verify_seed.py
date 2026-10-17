"""
verify_seed.py - READ-ONLY check that the tenant matches the company design (Step 6).

    python tools/verify_seed.py

Signs in as the lpc-collector app (read-only), NOT the seeder. That matters:
it proves the read-only app that the Copilot will use later can actually see
everything the seeder built. It compares what is live in Entra ID against
seeding/company.py and prints PASS / FAIL per check. It changes nothing.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lpc.graph import GraphClient, GraphError  # noqa: E402
from seeding import company as C  # noqa: E402

results: list[bool] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    results.append(ok)
    print(f"  {'PASS' if ok else 'FAIL'}  {label}{('  (' + detail + ')') if detail else ''}")


def main() -> int:
    g = GraphClient("collector")
    print("verify_seed.py - read-only check as the COLLECTOR app\n")

    # 1. Users carrying the seeded tag
    users = [u for u in g.get_all("/users?$select=id,mailNickname,companyName,accountEnabled"
                                  "&$expand=manager($select=id)")
             if u.get("companyName") == C.COMPANY]
    by_key = {u["mailNickname"]: u for u in users}
    expected = {C.key(f, l) for f, l, *_ in C.PEOPLE}
    check("seeded users", set(by_key) == expected,
          f"live {len(by_key)} / expected {len(expected)}")
    check("all seeded users enabled", all(u.get("accountEnabled") for u in users))

    # 2. Manager chain
    wrong = []
    for f, l, *_rest, mgr in C.PEOPLE:
        u = by_key.get(C.key(f, l))
        want = by_key.get(mgr, {}).get("id") if mgr else None
        have = (u or {}).get("manager", {}) or {}
        if u and have.get("id") != want:
            wrong.append(C.key(f, l))
    check("manager links", not wrong, f"{len(C.PEOPLE) - 1 - len(wrong)} correct"
          + (f", wrong: {', '.join(wrong[:5])}" if wrong else ""))

    # 3. Groups and memberships
    id_to_name = {u["id"]: u["mailNickname"] for u in users}
    group_ids = {}
    for name in C.GROUPS:
        found = (g.get(f"/groups?$filter=displayName eq '{name}'&$select=id") or {}).get("value", [])
        if found:
            group_ids[name] = found[0]["id"]
    check("groups", len(group_ids) == len(C.GROUPS), f"{len(group_ids)} / {len(C.GROUPS)}")
    id_to_name.update({v: k for k, v in group_ids.items()})
    bad = []
    total = 0
    for name, (_d, members, nested) in C.GROUPS.items():
        if name not in group_ids:
            continue
        live = {id_to_name.get(m["id"], m["id"]) for m in g.get_all(f"/groups/{group_ids[name]}/members?$select=id")}
        total += len(live)
        if live != set(members) | set(nested):
            bad.append(name)
    check("group memberships", not bad, f"{total} memberships" + (f", mismatched: {', '.join(bad)}" if bad else ""))

    # 4. Admin roles
    try:
        ok_roles = 0
        want_roles = sum(len(v) for v in C.ROLES.values())
        for role, members in C.ROLES.items():
            rd = (g.get(f"/roleManagement/directory/roleDefinitions?$filter=displayName eq '{role}'&$select=id")
                  or {}).get("value", [])
            if not rd:
                continue
            for m in members:
                uid = by_key.get(m, {}).get("id")
                hit = (g.get("/roleManagement/directory/roleAssignments"
                             f"?$filter=principalId eq '{uid}' and roleDefinitionId eq '{rd[0]['id']}'")
                       or {}).get("value", []) if uid else []
                ok_roles += bool(hit)
        check("admin role assignments", ok_roles == want_roles, f"{ok_roles} / {want_roles}")
    except GraphError as e:
        check("admin role assignments", False, f"collector can't read roles: {e.status} {e.code}")

    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed. Nothing was changed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
