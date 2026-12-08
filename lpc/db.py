"""
lpc/db.py - the local snapshot database (SQLite), shared by the collector and the engine.

Design rules:
  * Provider-neutral. Tables describe identity concepts (identities, groups, memberships,
    roles, apps, permissions), not Microsoft names, and every row says which provider it
    came from ("entra" today). An Okta collector can fill the same tables later.
  * Snapshots, not overwrites. Every collection run gets a snapshot_id, and every row is
    tagged with it, so two runs can be compared ("what changed since last week?").
  * No secrets. App credentials are stored as metadata only (name, type, start and end
    dates). Secret values and hints are never stored.
"""

from __future__ import annotations

import json
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    provider      TEXT NOT NULL,          -- 'entra' (later also 'okta')
    tenant_id     TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    collected_by  TEXT NOT NULL,          -- which identity read the data (e.g. 'lpc-collector')
    status        TEXT NOT NULL,          -- 'running' | 'complete' | 'failed'
    counts_json   TEXT
);

-- People (users). Apps live in service_principals.
CREATE TABLE IF NOT EXISTS identities (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    object_id     TEXT NOT NULL,
    display_name  TEXT,
    login_name    TEXT,                   -- Entra: userPrincipalName; Okta: login
    enabled       INTEGER,                -- 1 / 0
    user_type     TEXT,                   -- Member / Guest
    job_title     TEXT,
    department    TEXT,
    company_name  TEXT,
    created_at    TEXT,
    manager_id    TEXT,
    PRIMARY KEY (snapshot_id, object_id)
);

CREATE TABLE IF NOT EXISTS groups (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    object_id     TEXT NOT NULL,
    display_name  TEXT,
    description   TEXT,
    security_enabled   INTEGER,
    mail_enabled       INTEGER,
    role_assignable    INTEGER,           -- can hold admin roles
    dynamic            INTEGER,           -- membership set by rule
    PRIMARY KEY (snapshot_id, object_id)
);

-- DIRECT membership only. Effective (nested) membership is worked out by the engine.
CREATE TABLE IF NOT EXISTS memberships (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    group_id      TEXT NOT NULL,
    member_id     TEXT NOT NULL,
    member_kind   TEXT NOT NULL,          -- 'user' | 'group' | 'service_principal' | other
    PRIMARY KEY (snapshot_id, group_id, member_id)
);

CREATE TABLE IF NOT EXISTS roles (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    role_id       TEXT NOT NULL,
    display_name  TEXT,
    built_in      INTEGER,
    template_id   TEXT,
    PRIMARY KEY (snapshot_id, role_id)
);

CREATE TABLE IF NOT EXISTS role_assignments (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    assignment_id TEXT NOT NULL,
    principal_id  TEXT NOT NULL,          -- a user, group or service principal
    role_id       TEXT NOT NULL,
    scope         TEXT,                   -- '/' = whole tenant
    PRIMARY KEY (snapshot_id, assignment_id)
);

-- App definitions (Entra: app registrations).
CREATE TABLE IF NOT EXISTS apps (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    object_id     TEXT NOT NULL,
    app_id        TEXT,                   -- the client ID
    display_name  TEXT,
    created_at    TEXT,
    PRIMARY KEY (snapshot_id, object_id)
);

-- Credential METADATA only. Never values, never hints.
CREATE TABLE IF NOT EXISTS app_credentials (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    app_object_id TEXT NOT NULL,
    key_id        TEXT NOT NULL,
    kind          TEXT NOT NULL,          -- 'secret' | 'certificate'
    name          TEXT,
    starts_at     TEXT,
    expires_at    TEXT,
    PRIMARY KEY (snapshot_id, key_id)
);

CREATE TABLE IF NOT EXISTS app_owners (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    app_object_id TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, app_object_id, owner_id)
);

-- Phase 4: group OWNERS. An owner can add anyone (including themselves) to the group.
CREATE TABLE IF NOT EXISTS group_owners (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    group_id      TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, group_id, owner_id)
);

-- Phase 4: OWNERS of the app's identity in the tenant (enterprise app / service principal).
-- Like app registration owners, they can add credentials and act as the app.
CREATE TABLE IF NOT EXISTS sp_owners (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    sp_id         TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, sp_id, owner_id)
);

-- The app's identity inside the tenant (Entra: service principal). Permissions attach here.
CREATE TABLE IF NOT EXISTS service_principals (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    object_id     TEXT NOT NULL,
    app_id        TEXT,
    display_name  TEXT,
    enabled       INTEGER,
    sp_type       TEXT,
    owned_by_tenant INTEGER,              -- 1 = our own app, 0 = Microsoft / third party
    PRIMARY KEY (snapshot_id, object_id)
);

-- Application permissions an app has been granted (Entra: appRoleAssignments).
CREATE TABLE IF NOT EXISTS app_permissions (
    snapshot_id   INTEGER NOT NULL,
    provider      TEXT NOT NULL,
    grant_id      TEXT NOT NULL,
    sp_id         TEXT NOT NULL,          -- the app holding the permission
    resource_id   TEXT,                   -- the API it applies to
    resource_name TEXT,                   -- e.g. 'Microsoft Graph'
    permission    TEXT,                   -- e.g. 'Directory.ReadWrite.All'
    granted_at    TEXT,
    PRIMARY KEY (snapshot_id, grant_id)
);
"""

TABLES = ["identities", "groups", "memberships", "roles", "role_assignments", "apps",
          "app_credentials", "app_owners", "service_principals", "app_permissions",
          "group_owners", "sp_owners"]


def connect(path: str | None = None) -> sqlite3.Connection:
    from dotenv import load_dotenv
    load_dotenv()
    path = path or os.getenv("DB_PATH", "data/tenant.db")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    return con


def insert(con: sqlite3.Connection, table: str, rows: list[dict]) -> int:
    if not rows:
        return 0
    cols = list(rows[0].keys())
    sql = f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})"
    con.executemany(sql, [[r.get(c) for c in cols] for r in rows])
    return len(rows)


def latest_snapshot(con: sqlite3.Connection, provider: str = "entra") -> int | None:
    row = con.execute("SELECT max(snapshot_id) FROM snapshots WHERE provider=? AND status='complete'",
                      (provider,)).fetchone()
    return row[0] if row and row[0] is not None else None


def dumps(obj) -> str:
    return json.dumps(obj, sort_keys=True)
