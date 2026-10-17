"""
seed.py - build the clean TechsaConnect Lab company in Entra ID (Phase 1, Step 6).

    python seed.py            # DRY RUN (default): shows what would be created, changes nothing
    python seed.py --apply    # actually create it (asks you to type APPLY first)

Signs in as the lpc-seeder app. Reads the company design from seeding/company.py.

Safety, matching the project's "safe execution" requirement:
  * Dry run by default. Writes only happen with --apply AND a typed confirmation.
  * Idempotent: it checks before creating, so running it twice doesn't duplicate anything.
  * Manifest: every object it CREATES is recorded in seed_manifest.json (git-ignored),
    so teardown.py can roll back exactly what was seeded and nothing else.
  * Audit trail: every action (or skip) is appended to logs/seed_log.jsonl (git-ignored).
  * Passwords are random, strong, never printed and never saved. Nobody needs to sign
    in as these fake users.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import secrets
import string
import sys

from lpc.graph import GRAPH_ROOT, GraphClient, GraphError
from seeding import company as C

MANIFEST = "seed_manifest.json"
LOG_FILE = os.path.join("logs", "seed_log.jsonl")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def strong_password(length: int = 24) -> str:
    """Random password with upper, lower, digit and symbol (Entra needs 3 of the 4)."""
    pools = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#$%^&*-_=+"]
    chars = [secrets.choice(p) for p in pools]
    chars += [secrets.choice("".join(pools)) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def q(value: str) -> str:
    """Escape a value for an OData $filter string literal."""
    return value.replace("'", "''")


class Seeder:
    def __init__(self, graph: GraphClient | None, domain: str, apply: bool):
        self.g, self.domain, self.apply = graph, domain, apply
        self.ids: dict[str, str] = {}          # "first.last" or group name -> object id
        self.counts = {"created": 0, "would_create": 0, "exists": 0, "failed": 0}
        self.manifest = self._load_manifest()

    # ---- bookkeeping ------------------------------------------------------
    def _load_manifest(self) -> dict:
        if os.path.exists(MANIFEST):
            with open(MANIFEST, encoding="utf-8") as f:
                return json.load(f)
        return {"tenant_id": self.g.tenant_id if self.g else None, "created": []}

    def _record(self, kind: str, obj_id: str, name: str) -> None:
        self.manifest["created"].append({"type": kind, "id": obj_id, "name": name, "at": now()})
        with open(MANIFEST, "w", encoding="utf-8") as f:
            json.dump(self.manifest, f, indent=2)

    def log(self, action: str, target: str, result: str, detail: str = "") -> None:
        os.makedirs("logs", exist_ok=True)
        entry = {"ts": now(), "mode": "apply" if self.apply else "dry-run",
                 "action": action, "target": target, "result": result}
        if detail:
            entry["detail"] = detail
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        mark = {"created": "+", "would_create": "~", "exists": "=", "failed": "!"}.get(result, " ")
        print(f"  {mark} {action:<14} {target}{('  (' + detail + ')') if detail else ''}")
        if result in self.counts:
            self.counts[result] += 1

    # ---- lookups ----------------------------------------------------------
    def find_one(self, path: str) -> str | None:
        items = (self.g.get(path) or {}).get("value", [])
        return items[0]["id"] if items else None

    # ---- users ------------------------------------------------------------
    def ensure_user(self, person: tuple) -> None:
        first, last, title, dept, office, _mgr = person
        k = C.key(first, last)
        upn = f"{k}@{self.domain}"
        existing = self.find_one(f"/users?$filter=userPrincipalName eq '{q(upn)}'&$select=id")
        if existing:
            self.ids[k] = existing
            return self.log("user", k, "exists")
        if not self.apply:
            self.ids[k] = f"(new:{k})"
            return self.log("user", k, "would_create", f"{title}, {dept}")
        city, office_name = C.OFFICES[office]
        body = {
            "accountEnabled": True,
            "displayName": f"{first} {last}",
            "givenName": first, "surname": last,
            "mailNickname": k, "userPrincipalName": upn,
            "jobTitle": title, "department": dept,
            "officeLocation": office_name, "city": city,
            "country": "South Africa", "usageLocation": "ZA",
            "employeeId": f"TCL-{1001 + C.PEOPLE.index(person)}",
            "companyName": C.COMPANY,
            "passwordProfile": {"forceChangePasswordNextSignIn": True, "password": strong_password()},
        }
        try:
            created = self.g.post("/users", body)
            self.ids[k] = created["id"]
            self._record("user", created["id"], k)
            self.log("user", k, "created", f"{title}, {dept}")
        except GraphError as e:
            self.log("user", k, "failed", str(e))

    def ensure_manager(self, person: tuple) -> None:
        first, last, *_rest, mgr = person
        if not mgr:
            return
        k = C.key(first, last)
        uid, mid = self.ids.get(k), self.ids.get(mgr)
        if not uid or not mid:
            return self.log("manager", f"{k} -> {mgr}", "failed", "user or manager missing")
        if uid.startswith("(new:") or mid.startswith("(new:"):
            return self.log("manager", f"{k} -> {mgr}", "would_create")
        try:
            current = self.g.get(f"/users/{uid}/manager?$select=id")
            if current and current.get("id") == mid:
                return self.log("manager", f"{k} -> {mgr}", "exists")
        except GraphError as e:
            if e.status != 404:          # 404 = no manager set yet
                return self.log("manager", f"{k} -> {mgr}", "failed", str(e))
        if not self.apply:
            return self.log("manager", f"{k} -> {mgr}", "would_create")
        try:
            self.g.put(f"/users/{uid}/manager/$ref", {"@odata.id": f"{GRAPH_ROOT}/users/{mid}"}, retry_404=4)
            self.log("manager", f"{k} -> {mgr}", "created")
        except GraphError as e:
            self.log("manager", f"{k} -> {mgr}", "failed", str(e))

    # ---- groups -----------------------------------------------------------
    def ensure_group(self, name: str, description: str) -> None:
        existing = self.find_one(f"/groups?$filter=displayName eq '{q(name)}'&$select=id")
        if existing:
            self.ids[name] = existing
            return self.log("group", name, "exists")
        if not self.apply:
            self.ids[name] = f"(new:{name})"
            return self.log("group", name, "would_create", description)
        body = {"displayName": name, "description": f"{description} [{C.COMPANY}]",
                "mailEnabled": False, "securityEnabled": True,
                "mailNickname": name.lower().replace(" ", "-")}
        try:
            created = self.g.post("/groups", body)
            self.ids[name] = created["id"]
            self._record("group", created["id"], name)
            self.log("group", name, "created", description)
        except GraphError as e:
            self.log("group", name, "failed", str(e))

    def ensure_members(self, group: str, members: list[str]) -> None:
        gid = self.ids.get(group)
        if not gid:
            return self.log("membership", group, "failed", "group missing")
        current: set[str] = set()
        if not gid.startswith("(new:"):
            current = {m["id"] for m in self.g.get_all(f"/groups/{gid}/members?$select=id")}
        for m in members:
            mid = self.ids.get(m)
            label = f"{m} -> {group}"
            if not mid:
                self.log("membership", label, "failed", "member missing")
            elif mid in current:
                self.log("membership", label, "exists")
            elif not self.apply or gid.startswith("(new:") or mid.startswith("(new:"):
                self.log("membership", label, "would_create")
            else:
                try:
                    self.g.post(f"/groups/{gid}/members/$ref",
                                {"@odata.id": f"{GRAPH_ROOT}/directoryObjects/{mid}"}, retry_404=4)
                    self.log("membership", label, "created")
                except GraphError as e:
                    if e.status == 400 and "already exist" in str(e):
                        self.log("membership", label, "exists")
                    else:
                        self.log("membership", label, "failed", str(e))

    # ---- admin roles ------------------------------------------------------
    def ensure_role(self, role_name: str, users: list[str]) -> None:
        rid = self.find_one("/roleManagement/directory/roleDefinitions"
                            f"?$filter=displayName eq '{q(role_name)}'&$select=id")
        if not rid:
            return self.log("role", role_name, "failed", "role definition not found")
        for u in users:
            uid = self.ids.get(u)
            label = f"{u} -> {role_name}"
            if not uid:
                self.log("role", label, "failed", "user missing")
                continue
            if not uid.startswith("(new:"):
                exists = self.find_one("/roleManagement/directory/roleAssignments"
                                       f"?$filter=principalId eq '{uid}' and roleDefinitionId eq '{rid}'")
                if exists:
                    self.log("role", label, "exists")
                    continue
            if not self.apply or uid.startswith("(new:"):
                self.log("role", label, "would_create")
                continue
            try:
                created = self.g.post("/roleManagement/directory/roleAssignments",
                                      {"principalId": uid, "roleDefinitionId": rid, "directoryScopeId": "/"},
                                      retry_404=4)
                self._record("roleAssignment", created["id"], label)
                self.log("role", label, "created")
            except GraphError as e:
                self.log("role", label, "failed", str(e))

    # ---- run --------------------------------------------------------------
    def run(self) -> None:
        print("\n[1/5] Users")
        for p in C.PEOPLE:
            self.ensure_user(p)
        print("\n[2/5] Managers")
        for p in C.PEOPLE:
            self.ensure_manager(p)
        print("\n[3/5] Groups")
        for name, (desc, _u, _n) in C.GROUPS.items():
            self.ensure_group(name, desc)
        print("\n[4/5] Group memberships (users and nested groups)")
        for name, (_d, users, nested) in C.GROUPS.items():
            self.ensure_members(name, users + nested)
        print("\n[5/5] Admin role assignments")
        for role, users in C.ROLES.items():
            self.ensure_role(role, users)


def main() -> int:
    ap = argparse.ArgumentParser(description="Seed the clean TechsaConnect Lab company.")
    ap.add_argument("--apply", action="store_true", help="actually make changes (default is a dry run)")
    args = ap.parse_args()

    from dotenv import load_dotenv
    load_dotenv()
    domain = os.getenv("LAB_DOMAIN", "").strip()
    if not domain or domain.startswith("your") or "." not in domain:
        print("Missing in .env: LAB_DOMAIN (your tenant's primary domain, e.g. yourtenant.onmicrosoft.com)")
        return 1

    graph = GraphClient("seeder")
    mode = "APPLY" if args.apply else "DRY RUN (no changes)"
    print(f"seed.py - {mode}")
    print(f"  tenant: {graph.tenant_id[:8]}…   people: {len(C.PEOPLE)}   groups: {len(C.GROUPS)}   "
          f"role assignments: {sum(len(v) for v in C.ROLES.values())}")

    if args.apply:
        answer = input("\nThis will CREATE objects in your tenant using the seeder app.\n"
                       "Type APPLY to continue: ").strip()
        if answer != "APPLY":
            print("Cancelled. Nothing was changed.")
            return 1

    seeder = Seeder(graph, domain, args.apply)
    seeder.run()

    c = seeder.counts
    print(f"\nDone. created={c['created']}  would_create={c['would_create']}  "
          f"already existed={c['exists']}  failed={c['failed']}")
    print(f"Audit log: {LOG_FILE}" + (f"   Manifest (for rollback): {MANIFEST}" if args.apply else ""))
    if not args.apply:
        print("This was a dry run. Review the plan above, then run:  python seed.py --apply")
    return 1 if c["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
