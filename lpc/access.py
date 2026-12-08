"""
lpc/access.py - work out EFFECTIVE access from a snapshot (Phase 2, Step 3).

The snapshot stores only DIRECT memberships (like the portal's "Direct members" tab).
This module follows groups inside groups, all the way down, and remembers the PATH,
so every finding can explain how someone got their access:

    Fatima Ebrahim -> Finance-Month-End -> Finance-Payments-Approve

It only reads the local SQLite snapshot. It never talks to Microsoft.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict, deque


class Snapshot:
    """Everything the engine needs from one snapshot, loaded into memory once."""

    def __init__(self, con: sqlite3.Connection, snapshot_id: int):
        self.sid = snapshot_id
        q = lambda sql: con.execute(sql, (snapshot_id,)).fetchall()  # noqa: E731

        self.users = {r["object_id"]: dict(r) for r in q("SELECT * FROM identities WHERE snapshot_id=?")}
        self.groups = {r["object_id"]: dict(r) for r in q("SELECT * FROM groups WHERE snapshot_id=?")}
        self.group_by_name = {g["display_name"]: gid for gid, g in self.groups.items()}

        # direct members: group -> list of (member_id, kind)
        self.members: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for r in q("SELECT group_id, member_id, member_kind FROM memberships WHERE snapshot_id=?"):
            self.members[r["group_id"]].append((r["member_id"], r["member_kind"]))

        self.roles = {r["role_id"]: r["display_name"] for r in q("SELECT * FROM roles WHERE snapshot_id=?")}
        self.role_assignments = [dict(r) for r in q("SELECT * FROM role_assignments WHERE snapshot_id=?")]
        self.apps = {r["object_id"]: dict(r) for r in q("SELECT * FROM apps WHERE snapshot_id=?")}
        self.sps = {r["object_id"]: dict(r) for r in q("SELECT * FROM service_principals WHERE snapshot_id=?")}
        self.app_owners: dict[str, list[str]] = defaultdict(list)
        for r in q("SELECT app_object_id, owner_id FROM app_owners WHERE snapshot_id=?"):
            self.app_owners[r["app_object_id"]].append(r["owner_id"])
        self.credentials = [dict(r) for r in q("SELECT * FROM app_credentials WHERE snapshot_id=?")]
        # Phase 4: owners of groups and of enterprise apps (service principals)
        self.group_owners: dict[str, list[str]] = defaultdict(list)
        for r in q("SELECT group_id, owner_id FROM group_owners WHERE snapshot_id=?"):
            self.group_owners[r["group_id"]].append(r["owner_id"])
        self.sp_owners: dict[str, list[str]] = defaultdict(list)
        for r in q("SELECT sp_id, owner_id FROM sp_owners WHERE snapshot_id=?"):
            self.sp_owners[r["sp_id"]].append(r["owner_id"])
        self.app_permissions = [dict(r) for r in q("SELECT * FROM app_permissions WHERE snapshot_id=?")]

    # ---- names ---------------------------------------------------------------
    def name(self, object_id: str) -> str:
        if object_id in self.users:
            return self.users[object_id]["display_name"] or object_id
        if object_id in self.groups:
            return self.groups[object_id]["display_name"] or object_id
        if object_id in self.sps:
            return self.sps[object_id]["display_name"] or object_id
        return object_id

    # ---- effective membership ------------------------------------------------
    def effective_members(self, group_id: str) -> dict[str, list[str]]:
        """Every USER who is in this group directly or through nested groups.

        Returns {user_id: path}, where path is the list of group ids from the outer
        group down to the group the user is directly in. A direct member's path is
        just [group_id]. Breadth-first search, so each user gets their SHORTEST path.
        A 'seen' set stops infinite loops if two groups contain each other.
        """
        result: dict[str, list[str]] = {}
        queue = deque([[group_id]])
        seen = {group_id}
        while queue:
            path = queue.popleft()
            for member_id, kind in self.members.get(path[-1], []):
                if kind == "user":
                    result.setdefault(member_id, path)
                elif kind == "group" and member_id not in seen:
                    seen.add(member_id)
                    queue.append(path + [member_id])
        return result

    def path_text(self, user_id: str, path: list[str]) -> str:
        """'Fatima Ebrahim -> Finance-Month-End -> Finance-Payments-Approve'"""
        return " -> ".join([self.name(user_id)] + [self.name(g) for g in reversed(path)])
