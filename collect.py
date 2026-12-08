"""
collect.py - copy the tenant's identity data into a local SQLite snapshot (Phase 1, Step 8).

    python collect.py

Signs in as lpc-collector (READ-ONLY). It cannot change the tenant, even by mistake.
Writes to the database in DB_PATH (default data/tenant.db, git-ignored).

What it collects, and from which Graph endpoint:
  users (+ manager)             GET /users
  groups                        GET /groups
  direct group members          GET /groups/{id}/members
  admin role definitions        GET /roleManagement/directory/roleDefinitions
  admin role assignments        GET /roleManagement/directory/roleAssignments
  app registrations + creds     GET /applications            (credential metadata only)
  app owners                    GET /applications/{id}/owners
  group owners (Phase 4)        GET /groups/{id}/owners
  enterprise app owners (Ph. 4) GET /servicePrincipals/{id}/owners   (our own apps only)
  service principals            GET /servicePrincipals
  app permissions granted       GET /servicePrincipals/{id}/appRoleAssignments  (our own apps)

Every run is a new snapshot. Nothing is overwritten, so runs can be compared later.
Paging (@odata.nextLink) and throttling (HTTP 429 + Retry-After) are handled by lpc/graph.py.
"""

from __future__ import annotations

import datetime as dt
import sys

from lpc import db
from lpc.graph import GraphClient, GraphError

PROVIDER = "entra"
KIND = {  # @odata.type -> neutral member kind
    "#microsoft.graph.user": "user",
    "#microsoft.graph.group": "group",
    "#microsoft.graph.servicePrincipal": "service_principal",
    "#microsoft.graph.device": "device",
    "#microsoft.graph.orgContact": "contact",
}
CREDENTIAL_FIELDS = {  # Graph field name -> neutral credential kind (field names only, no credentials)
    "passwordCredentials": "secret",
    "keyCredentials": "certificate",
}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def b(v) -> int | None:
    return None if v is None else int(bool(v))


def main() -> int:
    g = GraphClient("collector")
    con = db.connect()
    cur = con.execute(
        "INSERT INTO snapshots (provider, tenant_id, started_at, collected_by, status) VALUES (?,?,?,?,?)",
        (PROVIDER, g.tenant_id, now(), "lpc-collector (read-only)", "running"))
    sid = cur.lastrowid
    con.commit()
    print(f"collect.py - snapshot #{sid} as the read-only COLLECTOR app\n")

    def base() -> dict:
        return {"snapshot_id": sid, "provider": PROVIDER}

    counts: dict[str, int] = {}

    def save(table: str, rows: list[dict], label: str) -> None:
        counts[table] = counts.get(table, 0) + db.insert(con, table, rows)
        print(f"  {label:<34} {len(rows):>5}")

    try:
        # 1. users (people)
        users = list(g.get_all("/users?$select=id,displayName,userPrincipalName,accountEnabled,userType,"
                               "jobTitle,department,companyName,createdDateTime&$expand=manager($select=id)"))
        save("identities", [{**base(), "object_id": u["id"], "display_name": u.get("displayName"),
                             "login_name": u.get("userPrincipalName"), "enabled": b(u.get("accountEnabled")),
                             "user_type": u.get("userType"), "job_title": u.get("jobTitle"),
                             "department": u.get("department"), "company_name": u.get("companyName"),
                             "created_at": u.get("createdDateTime"),
                             "manager_id": (u.get("manager") or {}).get("id")} for u in users], "users")

        # 2. groups and their DIRECT members
        groups = list(g.get_all("/groups?$select=id,displayName,description,securityEnabled,mailEnabled,"
                                "isAssignableToRole,groupTypes"))
        save("groups", [{**base(), "object_id": x["id"], "display_name": x.get("displayName"),
                         "description": x.get("description"), "security_enabled": b(x.get("securityEnabled")),
                         "mail_enabled": b(x.get("mailEnabled")), "role_assignable": b(x.get("isAssignableToRole")),
                         "dynamic": int("DynamicMembership" in (x.get("groupTypes") or []))} for x in groups],
             "groups")
        members = []
        for x in groups:
            for m in g.get_all(f"/groups/{x['id']}/members?$select=id"):
                members.append({**base(), "group_id": x["id"], "member_id": m["id"],
                                "member_kind": KIND.get(m.get("@odata.type"), m.get("@odata.type", "other"))})
        save("memberships", members, "direct group memberships")
        gowners = []
        for x in groups:                       # Phase 4: owners can add themselves to the group
            for o in g.get_all(f"/groups/{x['id']}/owners?$select=id"):
                gowners.append({**base(), "group_id": x["id"], "owner_id": o["id"]})
        save("group_owners", gowners, "group owners")

        # 3. admin roles
        roles = list(g.get_all("/roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,templateId"))
        save("roles", [{**base(), "role_id": r["id"], "display_name": r.get("displayName"),
                        "built_in": b(r.get("isBuiltIn")), "template_id": r.get("templateId")} for r in roles],
             "admin role definitions")
        assigns = list(g.get_all("/roleManagement/directory/roleAssignments"))
        save("role_assignments", [{**base(), "assignment_id": a["id"], "principal_id": a["principalId"],
                                   "role_id": a["roleDefinitionId"], "scope": a.get("directoryScopeId")}
                                  for a in assigns], "admin role assignments")

        # 4. app registrations, credential METADATA, owners
        apps = list(g.get_all("/applications?$select=id,appId,displayName,createdDateTime,"
                              "passwordCredentials,keyCredentials"))
        save("apps", [{**base(), "object_id": a["id"], "app_id": a.get("appId"),
                       "display_name": a.get("displayName"), "created_at": a.get("createdDateTime")}
                      for a in apps], "app registrations")
        creds = []
        for a in apps:
            for field, kind in CREDENTIAL_FIELDS.items():
                for c in a.get(field) or []:
                    # deliberately NOT stored: secretText (never returned anyway) and hint
                    creds.append({**base(), "app_object_id": a["id"], "key_id": c["keyId"], "kind": kind,
                                  "name": c.get("displayName"), "starts_at": c.get("startDateTime"),
                                  "expires_at": c.get("endDateTime")})
        save("app_credentials", creds, "app credentials (metadata only)")
        owners = []
        for a in apps:
            for o in g.get_all(f"/applications/{a['id']}/owners?$select=id"):
                owners.append({**base(), "app_object_id": a["id"], "owner_id": o["id"]})
        save("app_owners", owners, "app owners")

        # 5. service principals (every app's identity in the tenant, including Microsoft's)
        sps = list(g.get_all("/servicePrincipals?$select=id,appId,displayName,accountEnabled,"
                             "servicePrincipalType,appOwnerOrganizationId,appRoles"))
        save("service_principals", [{**base(), "object_id": s["id"], "app_id": s.get("appId"),
                                     "display_name": s.get("displayName"), "enabled": b(s.get("accountEnabled")),
                                     "sp_type": s.get("servicePrincipalType"),
                                     "owned_by_tenant": int((s.get("appOwnerOrganizationId") or "").lower()
                                                            == g.tenant_id.lower())} for s in sps],
             "service principals")

        # 5b. owners of OUR OWN apps' service principals (enterprise apps). Phase 4: they can act as the app too.
        spowners = []
        for s in sps:
            if (s.get("appOwnerOrganizationId") or "").lower() != g.tenant_id.lower():
                continue
            for o in g.get_all(f"/servicePrincipals/{s['id']}/owners?$select=id"):
                spowners.append({**base(), "sp_id": s["id"], "owner_id": o["id"]})
        save("sp_owners", spowners, "enterprise app owners")

        # 6. application permissions granted to OUR OWN apps (Microsoft's built-in apps are out of scope)
        role_names = {(s["id"], r["id"]): r.get("value") for s in sps for r in s.get("appRoles") or []}
        sp_names = {s["id"]: s.get("displayName") for s in sps}
        perms = []
        for s in sps:
            if (s.get("appOwnerOrganizationId") or "").lower() != g.tenant_id.lower():
                continue
            for p in g.get_all(f"/servicePrincipals/{s['id']}/appRoleAssignments"):
                perms.append({**base(), "grant_id": p["id"], "sp_id": s["id"], "resource_id": p.get("resourceId"),
                              "resource_name": p.get("resourceDisplayName") or sp_names.get(p.get("resourceId")),
                              "permission": role_names.get((p.get("resourceId"), p.get("appRoleId")),
                                                           p.get("appRoleId")),
                              "granted_at": p.get("createdDateTime")})
        save("app_permissions", perms, "app permissions (our apps)")

    except GraphError as e:
        con.execute("UPDATE snapshots SET status='failed', finished_at=? WHERE snapshot_id=?", (now(), sid))
        con.commit()
        print(f"\nFAILED: {e}\nSnapshot #{sid} marked as failed. Nothing in the tenant was changed.")
        return 1

    con.execute("UPDATE snapshots SET status='complete', finished_at=?, counts_json=? WHERE snapshot_id=?",
                (now(), db.dumps(counts), sid))
    con.commit()
    print(f"\nDone. Snapshot #{sid} complete: {sum(counts.values())} rows. Nothing in the tenant was changed.")
    print("Look inside it with:  python tools/inspect_db.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
