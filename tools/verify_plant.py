"""
verify_plant.py - READ-ONLY check that every planted problem in answer_key.md is live (Step 7).

    python tools/verify_plant.py

Signs in as the lpc-collector app (read-only). For each planted problem (P1-P8) and
each "must not flag" item (N1-N4) it reads the tenant through Microsoft Graph and prints
PASS / FAIL. It changes nothing.

Why a script when the problems were planted by hand: a person clicking in the portal can
miss a step. This check proves that the answer key matches what is really in the tenant,
using the same read-only identity the engine will use later.
"""

from __future__ import annotations

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lpc.graph import GraphClient, GraphError  # noqa: E402

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"   # Microsoft Graph's well-known appId
results: list[bool] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    results.append(ok)
    print(f"  {'PASS' if ok else 'FAIL'}  {label}{('  (' + detail + ')') if detail else ''}")


def one(g: GraphClient, path: str) -> dict | None:
    items = (g.get(path) or {}).get("value", [])
    return items[0] if items else None


def main() -> int:
    g = GraphClient("collector")
    print("verify_plant.py - read-only check of the planted problems, as the COLLECTOR app\n")

    # ---- lookups ------------------------------------------------------------------
    users: dict[str, dict] = {}

    def user(nick: str) -> dict:
        if nick not in users:
            users[nick] = one(g, f"/users?$filter=mailNickname eq '{nick}'"
                                 "&$select=id,displayName,accountEnabled,jobTitle") or {}
        return users[nick]

    def group_id(name: str) -> str | None:
        found = one(g, f"/groups?$filter=displayName eq '{name}'&$select=id")
        return found["id"] if found else None

    def direct(gid: str) -> set[str]:
        return {m["id"] for m in g.get_all(f"/groups/{gid}/members?$select=id")}

    def transitive(gid: str) -> set[str]:
        return {m["id"] for m in g.get_all(f"/groups/{gid}/transitiveMembers?$select=id")}

    def role_holders(role: str) -> set[str]:
        rd = one(g, f"/roleManagement/directory/roleDefinitions?$filter=displayName eq '{role}'&$select=id")
        if not rd:
            return set()
        return {a["principalId"] for a in g.get_all(
            f"/roleManagement/directory/roleAssignments?$filter=roleDefinitionId eq '{rd['id']}'")}

    graph_sp = one(g, f"/servicePrincipals?$filter=appId eq '{GRAPH_APP_ID}'&$select=id,appRoles") or {}
    graph_roles = {r["id"]: r["value"] for r in graph_sp.get("appRoles", [])}

    def app_permissions(display_name: str) -> set[str]:
        sp = one(g, f"/servicePrincipals?$filter=displayName eq '{display_name}'&$select=id")
        if not sp:
            return set()
        return {graph_roles.get(a["appRoleId"], a["appRoleId"])
                for a in g.get_all(f"/servicePrincipals/{sp['id']}/appRoleAssignments")
                if a.get("resourceId") == graph_sp.get("id")}

    def application(display_name: str) -> dict:
        return one(g, f"/applications?$filter=displayName eq '{display_name}'"
                      "&$select=id,displayName,passwordCredentials") or {}

    # ---- P1 leavers ---------------------------------------------------------------
    print("Planted problems")
    leavers = group_id("HR-Leavers")
    johan, tumelo = user("johan.botha"), user("tumelo.sithole")
    in_leavers = direct(leavers) if leavers else set()
    check("P1 leavers listed in HR-Leavers", {johan.get("id"), tumelo.get("id")} <= in_leavers)
    check("P1 both leavers still enabled", bool(johan.get("accountEnabled")) and bool(tumelo.get("accountEnabled")))
    create = group_id("Finance-Payments-Create")
    check("P1 leaver Tumelo still in Finance-Payments-Create", bool(create) and tumelo.get("id") in direct(create))

    # ---- P2 / P3 excessive roles ------------------------------------------------
    check("P2 sales rep Refilwe holds User Administrator", user("refilwe.moloi").get("id") in role_holders("User Administrator"))
    ga = role_holders("Global Administrator")
    check("P3 developer Priya holds Global Administrator", user("priya.naidoo").get("id") in ga)

    # ---- P4 / P5 SoD ----------------------------------------------------------------
    approve = group_id("Finance-Payments-Approve")
    create_direct = direct(create) if create else set()
    approve_direct = direct(approve) if approve else set()
    approve_all = transitive(approve) if approve else set()
    bongani, fatima = user("bongani.ndlovu").get("id"), user("fatima.ebrahim").get("id")
    check("P4 Bongani directly in both Create and Approve", bongani in create_direct and bongani in approve_direct)
    month_end = group_id("Finance-Month-End")
    check("P5 Finance-Month-End nested inside Approve", bool(month_end) and month_end in approve_direct)
    check("P5 Fatima hidden: not a direct approver", fatima not in approve_direct)
    check("P5 Fatima effective approver and also in Create", fatima in approve_all and fatima in create_direct)

    # ---- P6 / P7 HR-Sync ----------------------------------------------------------
    hr_perms = app_permissions("HR-Sync")
    check("P6 HR-Sync holds Directory.ReadWrite.All (consented)", "Directory.ReadWrite.All" in hr_perms,
          ", ".join(sorted(hr_perms)) or "none")
    secrets = application("HR-Sync").get("passwordCredentials", [])
    now = dt.datetime.now(dt.timezone.utc)
    def parse(ts: str) -> dt.datetime:   # Graph timestamps can carry 7-digit fractions; keep seconds only
        return dt.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    days = sorted((parse(s["endDateTime"]) - now).days for s in secrets)
    check("P7 HR-Sync has a secret expiring within 14 days", any(d <= 14 for d in days),
          f"{len(secrets)} secret(s), days left: {days}")

    # ---- P8 escalation path --------------------------------------------------------
    legacy = application("Legacy-Automation")
    owners = {o["id"] for o in g.get_all(f"/applications/{legacy['id']}/owners?$select=id")} if legacy else set()
    thabo = user("thabo.letsoalo").get("id")
    check("P8 Support Agent Thabo owns Legacy-Automation", thabo in owners)
    check("P8 Legacy-Automation holds RoleManagement.ReadWrite.Directory (consented)",
          "RoleManagement.ReadWrite.Directory" in app_permissions("Legacy-Automation"))
    check("P8 Thabo holds no admin role himself", all(
        thabo not in role_holders(r) for r in ("Global Administrator", "User Administrator",
                                                "Helpdesk Administrator", "Privileged Role Administrator")))

    # ---- must not flag -------------------------------------------------------------
    print("\nMust NOT be flagged (legitimate baseline still intact)")
    helpdesk = role_holders("Helpdesk Administrator")
    check("N1 three Helpdesk Technicians hold Helpdesk Administrator",
          {user(n).get("id") for n in ("themba.zulu", "karabo.mabaso", "nomsa.cele")} <= helpdesk)
    check("N2 IT Manager Lerato holds User Administrator", user("lerato.mahlangu").get("id") in role_holders("User Administrator"))
    check("N3 exactly 2 Global Administrators (lab owner + planted Priya)", len(ga) == 2, f"{len(ga)} found")
    check("N4 Naledi and Pieter approve but do not create",
          {user("naledi.khumalo").get("id"), user("pieter.vandermerwe").get("id")} <= approve_direct
          and not ({user("naledi.khumalo").get("id"), user("pieter.vandermerwe").get("id")} & create_direct))

    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed. Nothing was changed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GraphError as e:
        print(f"Graph error: {e}")
        sys.exit(2)
