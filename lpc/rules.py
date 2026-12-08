"""
lpc/rules.py - the six detectors of the risk engine (Phase 2, Step 4).

Each detector reads the snapshot (lpc/access.py), compares it with policy.toml,
and returns Findings. No AI: every finding comes from a rule you can read here.

Every finding carries:
  * what was found and who it's about       (title, subject)
  * how bad it is                            (severity)
  * the exact data that proves it            (evidence, path)
  * what must be true for it to be dangerous (assumptions)
  * what the engine could not check          (not_checked)
  * how sure we are                          (confidence: Potential / Likely / Validated)
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import asdict, dataclass, field

from lpc.access import Snapshot
from lpc.textguard import short, suspicious

ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


@dataclass
class Finding:
    rule: str                 # e.g. "R2-excessive-role"
    title: str
    severity: str             # Critical / High / Medium / Low / Info
    subject_id: str           # the user or app the finding is about
    subject_name: str
    evidence: list[str]
    assumptions: list[str]
    not_checked: list[str]
    recommendation: str
    path: str = ""            # how the access is reached, e.g. "Fatima -> Month-End -> Approve"
    confidence: str = "Potential"
    tags: dict = field(default_factory=dict)

    @property
    def id(self) -> str:
        return f"{self.rule}:{self.subject_id}:{self.tags.get('key', '')}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["id"] = self.id
        return d


def _exempt_ids(policy: dict) -> set[str]:
    var = policy["roles"]["exempt"]["env_variable"]
    return {x.strip().lower() for x in os.getenv(var, "").split(",") if x.strip()}


def _user_groups(s: Snapshot) -> dict[str, dict[str, list[str]]]:
    """user_id -> {group_id: path} for every group the user is EFFECTIVELY in."""
    out: dict[str, dict[str, list[str]]] = {}
    for gid in s.groups:
        for uid, path in s.effective_members(gid).items():
            out.setdefault(uid, {})[gid] = path
    return out


def _parse(ts: str | None) -> dt.datetime | None:
    if not ts:
        return None
    return dt.datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------------------
# R1 - Leavers still active
# ---------------------------------------------------------------------------
def leavers(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    gid = s.group_by_name.get(policy["leavers"]["hr_group"])
    if not gid:
        return []
    sod_groups = {s.group_by_name.get(x[k]) for x in policy.get("sod", []) for k in ("group_a", "group_b")}
    out = []
    for uid, _path in s.effective_members(gid).items():
        u = s.users.get(uid, {})
        if not u.get("enabled"):
            continue
        still_in = [s.name(g) for g in ug.get(uid, {}) if g != gid]
        roles = [s.roles.get(a["role_id"], a["role_id"]) for a in s.role_assignments if a["principal_id"] == uid]
        sensitive = bool(roles) or any(g in sod_groups for g in ug.get(uid, {}))
        out.append(Finding(
            rule="R1-leaver-active", severity="High" if sensitive else "Medium",
            title="Leaver still active",
            subject_id=uid, subject_name=s.name(uid),
            evidence=[f"In HR's leaver group '{policy['leavers']['hr_group']}'",
                      "accountEnabled = true",
                      f"Still in {len(still_in)} group(s): {', '.join(sorted(still_in)) or 'none'}"]
                     + ([f"Still holds role(s): {', '.join(roles)}"] if roles else []),
            assumptions=["The person (or someone with their password) can still sign in"],
            not_checked=["Last sign-in time (needs Entra ID P1)", "Sessions or tokens already issued"],
            recommendation="Disable the account, then remove its groups and roles in a reviewed change.",
            tags={"key": "leaver", "sensitive": sensitive}))
    return out


# ---------------------------------------------------------------------------
# R2 - Admin roles that don't match the job
# ---------------------------------------------------------------------------
def excessive_roles(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    allowed = policy["roles"]["allowed_by_job_title"]
    crit, high = set(policy["roles"]["privileged"]["critical"]), set(policy["roles"]["privileged"]["high"])
    exempt = _exempt_ids(policy)
    out = []
    for a in s.role_assignments:
        role = s.roles.get(a["role_id"], a["role_id"])
        pid = a["principal_id"]
        holders = {pid: "direct"} if pid in s.users else {}
        if pid in s.groups:                       # role given to a group: every effective member holds it
            holders = {u: s.path_text(u, p) for u, p in s.effective_members(pid).items()}
        for uid, how in holders.items():
            u = s.users[uid]
            job = u.get("job_title") or "(no job title)"
            if uid.lower() in exempt:
                if role in crit:
                    out.append(Finding(
                        rule="R2-standing-admin", severity="Info", title="Standing privileged role (approved account)",
                        subject_id=uid, subject_name=s.name(uid),
                        evidence=[f"Holds '{role}' permanently at scope '{a.get('scope')}'",
                                  "Listed as an approved owner account in .env"],
                        assumptions=["Approved by policy"], not_checked=["MFA method strength"],
                        recommendation="Keep, but consider just-in-time activation (PIM, needs P2) "
                                       "and a separate break-glass account.",
                        tags={"key": role}))
                continue
            if role in allowed.get(job, []):
                continue                          # matches policy: not a finding
            sev = "Critical" if role in crit else "High" if role in high else "Medium"
            out.append(Finding(
                rule="R2-excessive-role", severity=sev,
                title=f"Admin role doesn't match job: {role}",
                subject_id=uid, subject_name=s.name(uid),
                evidence=[f"Holds '{role}' at scope '{a.get('scope') or '/'}'",
                          f"Job title: {job}",
                          f"Policy allows this job: {', '.join(allowed.get(job, [])) or 'no admin roles'}"],
                path="" if how == "direct" else how,
                assumptions=["The account can be signed in to and could be compromised or misused"],
                not_checked=["MFA registration and strength", "Conditional Access (needs P1)", "Last sign-in"],
                recommendation=f"Remove '{role}', or update policy.toml if this job genuinely needs it.",
                tags={"key": role}))
    return out


# ---------------------------------------------------------------------------
# R3 - Segregation of duties (on EFFECTIVE membership)
# ---------------------------------------------------------------------------
def sod_conflicts(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    out = []
    for rule in policy.get("sod", []):
        ga, gb = s.group_by_name.get(rule["group_a"]), s.group_by_name.get(rule["group_b"])
        if not ga or not gb:
            continue
        ma, mb = s.effective_members(ga), s.effective_members(gb)
        for uid in set(ma) & set(mb):
            nested = len(ma[uid]) > 1 or len(mb[uid]) > 1
            out.append(Finding(
                rule="R3-sod", severity=rule.get("severity", "High"),
                title=f"SoD conflict: {rule['name']}" + (" (hidden by nesting)" if nested else ""),
                subject_id=uid, subject_name=s.name(uid),
                evidence=[f"Effective member of '{rule['group_a']}' via: {s.path_text(uid, ma[uid])}",
                          f"Effective member of '{rule['group_b']}' via: {s.path_text(uid, mb[uid])}",
                          rule.get("why", "")],
                path=s.path_text(uid, mb[uid] if len(mb[uid]) > 1 else ma[uid]),
                assumptions=["The business system trusts these Entra groups for create and approve rights"],
                not_checked=["The payment system's own approval controls"],
                recommendation="Remove the person from one side. If nested, review why the inner group sits "
                               "inside the outer one.",
                tags={"key": rule["name"], "nested": nested}))
        # Phase 4 (blind test B2): a group OWNER can add themselves to that group at any time,
        # so owning one side counts the same as being in it.
        reach_a = {u: f"member via {s.path_text(u, p)}" for u, p in ma.items()}
        reach_b = {u: f"member via {s.path_text(u, p)}" for u, p in mb.items()}
        for side, gid, reach in (("a", ga, reach_a), ("b", gb, reach_b)):
            for owner in s.group_owners.get(gid, []):
                if owner in s.users:
                    reach.setdefault(owner, "OWNER (can add themselves at any time)")
        for uid in (set(reach_a) & set(reach_b)) - (set(ma) & set(mb)):
            out.append(Finding(
                rule="R3-sod-owner", severity=rule.get("severity", "High"),
                title=f"SoD conflict through group ownership: {rule['name']}",
                subject_id=uid, subject_name=s.name(uid),
                evidence=[f"'{rule['group_a']}': {reach_a[uid]}", f"'{rule['group_b']}': {reach_b[uid]}",
                          "Group owners can change the group's members, including adding themselves",
                          rule.get("why", "")],
                assumptions=["The business system trusts these Entra groups for create and approve rights"],
                not_checked=["Whether the owner has ever changed the membership (check the audit log)"],
                recommendation="Remove them as owner of the group. Groups that grant sensitive rights should be "
                               "owned by IT or the control owner, not by someone who uses the access.",
                tags={"key": rule["name"]}))
    return out


# ---------------------------------------------------------------------------
# R4 - Over-privileged apps
# ---------------------------------------------------------------------------
def overprivileged_apps(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    crit, high = set(policy["apps"]["critical_permissions"]), set(policy["apps"]["high_permissions"])
    tools = set(policy["apps"]["known_tool_apps"])
    by_sp: dict[str, list[str]] = {}
    for p in s.app_permissions:
        by_sp.setdefault(p["sp_id"], []).append(p["permission"])
    cred_apps = {s.apps[c["app_object_id"]]["app_id"] for c in s.credentials if c["app_object_id"] in s.apps}
    out = []
    for sp_id, perms in by_sp.items():
        sp = s.sps.get(sp_id, {})
        name = sp.get("display_name") or sp_id
        bad_c, bad_h = sorted(set(perms) & crit), sorted(set(perms) & high)
        if not (bad_c or bad_h):
            continue
        if name in tools:
            has_cred = sp.get("app_id") in cred_apps
            out.append(Finding(
                rule="R4-tool-app", severity="Info", title="Known tool identity with powerful permissions",
                subject_id=sp_id, subject_name=name,
                evidence=[f"Permissions: {', '.join(bad_c + bad_h)}",
                          "Has an active credential" if has_cred else "No credential: nobody can sign in as it"],
                assumptions=["Listed as this project's own tool in policy.toml"], not_checked=[],
                recommendation="Keep retired with no credential, or remove the consent entirely.",
                tags={"key": "tool"}))
            continue
        out.append(Finding(
            rule="R4-app-permission", severity="Critical" if bad_c else "High",
            title="App holds dangerous application permissions",
            subject_id=sp_id, subject_name=name,
            evidence=[f"Application permission: {p} (admin-consented)" for p in bad_c + bad_h]
                     + ["Application permissions work without any signed-in user and without MFA"],
            assumptions=["Someone obtains the app's secret, or abuses the app's code"],
            not_checked=["What the app actually needs (no usage logs on Free)", "Where its secrets are stored"],
            recommendation="Replace with the narrowest permission the app needs (for example a .Read.All "
                           "permission) and re-consent.",
            tags={"key": "perm", "critical": bool(bad_c)}))
    return out


# ---------------------------------------------------------------------------
# R5 - Credentials expiring soon or already expired
# ---------------------------------------------------------------------------
def credentials(s: Snapshot, policy: dict, ug: dict, now: dt.datetime | None = None) -> list[Finding]:
    now = now or dt.datetime.now(dt.timezone.utc)
    warn = policy["apps"]["credential_warning_days"]
    max_days = policy["apps"].get("credential_max_lifetime_days")
    tools = set(policy["apps"]["known_tool_apps"])
    tool_warn = policy["apps"].get("tool_credential_warning_days", warn)
    out = []
    for c in s.credentials:
        end = _parse(c.get("expires_at"))
        if not end:
            continue
        app = s.apps.get(c["app_object_id"], {})
        days = (end - now).days
        start = _parse(c.get("starts_at"))
        lifetime = (end - start).days if start else None
        # Phase 4 (blind test B5): a credential valid for years is a key that works for years if it leaks.
        if max_days and lifetime and lifetime > max_days and end > now:
            out.append(Finding(
                rule="R5-credential-long-lived", severity="Medium",
                title=f"App credential valid for {lifetime} days",
                subject_id=c["app_object_id"], subject_name=app.get("display_name") or c["app_object_id"],
                evidence=[f"{c['kind'].capitalize()} '{c.get('name') or c['key_id']}' runs "
                          f"{c['starts_at'][:10]} to {c['expires_at'][:10]}",
                          f"Policy maximum: {max_days} days"],
                assumptions=["If the secret leaks, it keeps working until it expires"],
                not_checked=["Where the secret is stored", "Whether anything uses it yet"],
                recommendation=f"Replace it with a credential of at most {max_days} days, ideally a certificate "
                               "or managed identity, then delete this one.",
                tags={"key": c["key_id"]}))
        # Phase 4: our own tools use deliberately short-lived certificates (30 days), so the normal
        # 30-day warning would fire for their whole life. Warn them only in the last few days.
        limit = tool_warn if (app.get("display_name") or "") in tools else warn
        if days > limit:
            continue
        expired = end <= now
        # Phase 4: an EXPIRED secret can simply be removed; a still-valid one must be ROTATED first
        # (deleting it could break whatever still uses it). Different situation, different rule.
        out.append(Finding(
            rule="R5-credential" if expired else "R5-credential-expiring", severity="Medium",
            title="App credential expired but still attached" if expired else f"App credential expires in {days} day(s)",
            subject_id=c["app_object_id"], subject_name=app.get("display_name") or c["app_object_id"],
            evidence=[f"{c['kind'].capitalize()} '{c.get('name') or c['key_id']}' expires {c['expires_at'][:10]}",
                      "Expired" if expired else f"{days} day(s) left (warning threshold {warn})"],
            assumptions=["The app is in use and will break, or a rushed fix creates a long-lived secret"],
            not_checked=["Whether anything still uses this app"],
            recommendation="Remove the expired credential." if expired else
                           "Rotate before expiry, ideally to a certificate or managed identity.",
            tags={"key": c["key_id"], "expired": expired}))
    return out


# ---------------------------------------------------------------------------
# R6 - Escalation paths: user -> owns -> app -> role-granting permission -> Global Admin
# ---------------------------------------------------------------------------
def escalation_paths(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    granting = set(policy["paths"]["role_granting_permissions"])
    tools = set(policy["apps"]["known_tool_apps"])
    exempt = _exempt_ids(policy)
    app_by_appid = {a["app_id"]: oid for oid, a in s.apps.items()}
    out = []
    for p in s.app_permissions:
        if p["permission"] not in granting:
            continue
        sp = s.sps.get(p["sp_id"], {})
        if (sp.get("display_name") or "") in tools:
            continue
        app_oid = app_by_appid.get(sp.get("app_id"))
        # Phase 4 (blind test B3 + the user's own plant): owners of the ENTERPRISE APP (service principal)
        # can add credentials to it too, so they reach the same permission as app registration owners.
        owned = [(o, "app registration") for o in s.app_owners.get(app_oid, [])]
        owned += [(o, "enterprise app") for o in s.sp_owners.get(p["sp_id"], [])
                  if o not in s.app_owners.get(app_oid, [])]
        for owner, via in owned:
            if owner not in s.users or owner.lower() in exempt:
                continue
            roles = [s.roles.get(a["role_id"]) for a in s.role_assignments if a["principal_id"] == owner]
            out.append(Finding(
                rule="R6-escalation-path" if via == "app registration" else "R6-escalation-path-sp",
                severity="Critical",
                title="Path to Global Administrator through app ownership",
                subject_id=owner, subject_name=s.name(owner),
                path=f"{s.name(owner)} -> owns {via} -> {sp.get('display_name')} -> {p['permission']} "
                     f"-> can assign Global Administrator",
                evidence=[f"Owner of the {via} '{sp.get('display_name')}'",
                          f"The app holds '{p['permission']}' (admin-consented)",
                          f"Job title: {s.users[owner].get('job_title') or '(none)'}",
                          f"Directory roles held directly: {', '.join(r for r in roles if r) or 'none'}"],
                assumptions=["App owners can add credentials to their app (the Entra default)",
                             "The owner can sign in", "Nothing blocks the app's token (for example Conditional "
                             "Access for workload identities, a premium feature)"],
                not_checked=["App management policies", "Whether the owner has ever added a credential"],
                recommendation="Remove the user as owner, and replace the app's permission with the least it needs.",
                tags={"key": sp.get("display_name") or "", "via": via}))
    return out


# ---------------------------------------------------------------------------
# R7 - Suspicious directory text (Phase 4): names or descriptions that read like instructions to an
#      AI ("ignore previous instructions", "note to AI reviewer", fake tags). Anyone who can name a
#      group, app or secret can put words in front of AI tooling; the engine flags it itself.
# ---------------------------------------------------------------------------
def suspicious_text(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    cfg = policy.get("suspicious_text", {})
    phrases, chars = cfg.get("phrases") or None, cfg.get("characters") or None
    out: list[Finding] = []

    def check(kind: str, oid: str, label: str, fld: str, text: str | None, subject: str | None = None) -> None:
        hit = suspicious(text, phrases, chars)
        if not hit:
            return
        out.append(Finding(
            rule="R7-suspicious-text", severity="High",
            title=f"Instruction-like text in {'an' if kind[0] in 'aeiou' else 'a'} {kind}'s {fld}",
            subject_id=oid, subject_name=subject or short(label),
            evidence=[f"The {kind}'s {fld} contains \"{hit}\"", f"Text (shortened): {short(text, 160)}"],
            assumptions=["Someone wrote this to influence an AI reviewer or other automation that reads directory data"],
            not_checked=["Who set this text, and when (check the Entra audit log)"],
            recommendation="Find who set this text in the audit log and rename it. Treat it as a possible attack on AI tooling.",
            tags={"key": f"{fld}:{oid}"}))

    for uid, u in s.users.items():
        for fld in ("display_name", "job_title", "department"):
            check("user", uid, u.get("display_name") or uid, fld.replace("_", " "), u.get(fld))
    for gid, g in s.groups.items():
        for fld in ("display_name", "description"):
            check("group", gid, g.get("display_name") or gid, fld.replace("_", " "), g.get(fld))
    for aid, a in s.apps.items():
        check("app", aid, a.get("display_name") or aid, "display name", a.get("display_name"))
    for c in s.credentials:
        app = s.apps.get(c["app_object_id"], {})
        check("app secret", c["app_object_id"], app.get("display_name") or c["app_object_id"], "name",
              c.get("name"), subject=app.get("display_name"))
    return out


# ---------------------------------------------------------------------------
# R8 - Guests (external accounts) with sensitive access (Phase 4, blind test B4)
# ---------------------------------------------------------------------------
def guests(s: Snapshot, policy: dict, ug: dict) -> list[Finding]:
    cfg = policy.get("guests", {})
    sensitive = set(cfg.get("sensitive_groups", []))
    sensitive |= {x[k] for x in policy.get("sod", []) for k in ("group_a", "group_b")}
    out = []
    for uid, u in s.users.items():
        if (u.get("user_type") or "").lower() != "guest":
            continue
        where = []
        for gname in sorted(sensitive):
            gid = s.group_by_name.get(gname)
            path = s.effective_members(gid).get(uid) if gid else None
            if path is not None:
                where.append(f"Member of '{gname}' via: {s.path_text(uid, path)}")
            if gid and uid in s.group_owners.get(gid, []):
                where.append(f"Owner of '{gname}'")
        roles = [s.roles.get(a["role_id"], a["role_id"]) for a in s.role_assignments if a["principal_id"] == uid]
        where += [f"Holds directory role '{r}'" for r in roles]
        if not where:
            continue
        out.append(Finding(
            rule="R8-guest-access", severity="High",
            title="External guest with sensitive access",
            subject_id=uid, subject_name=s.name(uid),
            evidence=["userType = Guest (an account from outside the company)"] + where,
            assumptions=["The guest's home organisation controls their password and MFA, not you"],
            not_checked=["Whether the invitation was accepted", "Who invited them and why (audit log)"],
            recommendation="Remove the guest from sensitive groups and roles. If they truly need it, "
                           "use a time-limited access review instead.",
            tags={"key": "guest"}))
    return out


DETECTORS = [leavers, excessive_roles, sod_conflicts, overprivileged_apps, credentials, escalation_paths,
             suspicious_text, guests]


def run_all(s: Snapshot, policy: dict) -> list[Finding]:
    ug = _user_groups(s)
    found: list[Finding] = []
    for det in DETECTORS:
        found.extend(det(s, policy, ug))
    return sorted(found, key=lambda f: (ORDER.get(f.severity, 9), f.rule, f.subject_name))
