"""
lpc/risk_catalog.py - every identity risk this project knows about: built, or planned.

Two parts:

  PART 1 - BUILT AND TESTED
      Rules that run in lpc/rules.py today. Each one was proven against a planted
      problem in the lab tenant (P1-P10 in Phases 1-4, B1-B5 and X in the Phase 4 blind test).

  PART 2 - POSSIBLE PROBLEMS WE COULD ENCOUNTER (planned, NOT built yet)
      Risks we have not met in the lab yet, written down before they happen, so the tool
      grows from a plan and not only from surprises. Each entry says:
        * why it is risky
        * how it would be detected (which Microsoft Graph data, which permission or licence)
        * how it would be fixed
      None of these run yet. They are a design backlog, not a claim of coverage.

Fields:
    id       catalog ID (ACC-01, PRV-03, ...)
    area     ACC accounts | PRV privileged access | GRP groups | APP apps and service principals
             AUT authentication policy | TEN tenant and external settings | HYB hybrid identity
             MON monitoring | AIX AI and automation safety
    title    short name
    risk     why it matters, in one sentence
    detect   where the evidence comes from
    needs    licence / permission / API notes ("Free" = works on Entra ID Free)
    fix      what a reviewer would do
    mitre    MITRE ATT&CK (Enterprise) technique, where one clearly fits
    status   "built" (with the rule name and tests) or "planned"

Show it with:  python tools/catalog.py        (or --md to write docs/RISK-CATALOG.md)
"""

from __future__ import annotations


def R(id, area, title, risk, detect, needs, fix, mitre="", status="planned", rule="", tested=""):
    return {"id": id, "area": area, "title": title, "risk": risk, "detect": detect, "needs": needs,
            "fix": fix, "mitre": mitre, "status": status, "rule": rule, "tested": tested}


# =============================================================================================
# PART 1 - BUILT AND TESTED (runs in lpc/rules.py)
# =============================================================================================
BUILT = [
    R("ACC-01", "ACC", "Leaver still active",
      "Someone HR says has left can still sign in.",
      "HR-Leavers group (effective, nested) + accountEnabled", "Free",
      "Disable the account, then remove groups and roles", "T1078.004",
      "built", "R1-leaver-active", "P1, P9, B1 (nested)"),
    R("PRV-01", "PRV", "Admin role doesn't match the job",
      "A directory role that the person's job title doesn't need.",
      "roleAssignments (direct and via groups) vs policy allowed_by_job_title", "Free",
      "Remove the role, or change policy if the job really needs it", "T1078.004",
      "built", "R2-excessive-role", "P2, P3; N1, N2 must not flag"),
    R("PRV-02", "PRV", "Standing privileged role (approved account)",
      "An approved admin holds Global Admin permanently instead of just-in-time.",
      "roleAssignments for accounts listed in LAB_OWNER_OBJECT_IDS", "Free (PIM fix needs P2)",
      "Keep, but move to PIM activation and keep a separate break-glass account", "",
      "built", "R2-standing-admin", "N3 (reported as Info, not a finding)"),
    R("GRP-01", "GRP", "Segregation of duties conflict (membership)",
      "One person can both create and approve a supplier payment.",
      "Effective membership of both groups in a [[sod]] pair", "Free",
      "Remove the person from one side; review nested groups", "",
      "built", "R3-sod", "P4 (direct), P5 (hidden by nesting); N4 must not flag"),
    R("GRP-02", "GRP", "Segregation of duties conflict (ownership)",
      "An owner of one side of the pair can add themselves to it at any time.",
      "group owners + effective membership", "Free",
      "Remove them as owner; sensitive groups owned by IT or the control owner", "T1098",
      "built", "R3-sod-owner", "B2 (blind test)"),
    R("APP-01", "APP", "App holds dangerous application permissions",
      "An app can change the directory or read all mail/files with no user and no MFA.",
      "servicePrincipals/{id}/appRoleAssignments vs policy critical/high lists", "Free",
      "Replace with the narrowest permission and re-consent", "T1528",
      "built", "R4-app-permission", "P6, P8 related"),
    R("APP-02", "APP", "Known tool app with powerful permissions",
      "This project's own identities, reported so they are never forgotten.",
      "known_tool_apps in policy + credential present or not", "Free",
      "Keep retired with no credential, or remove the consent", "",
      "built", "R4-tool-app", "lpc-seeder (Info)"),
    R("APP-03", "APP", "Expired credential still attached",
      "Clutter that hides real secrets, and tempts a rushed long-lived replacement.",
      "applications passwordCredentials / keyCredentials endDateTime", "Free",
      "Delete the expired credential", "",
      "built", "R5-credential", "P7"),
    R("APP-04", "APP", "Credential expiring soon",
      "The app will break, or someone will create a long-lived secret in a hurry.",
      "credential endDateTime within credential_warning_days", "Free",
      "Rotate first (new credential, move, test), then delete the old one", "",
      "built", "R5-credential-expiring", "P10 related; N5 must not flag"),
    R("APP-05", "APP", "Long-lived credential",
      "A secret valid for years keeps working for years if it leaks.",
      "credential lifetime > credential_max_lifetime_days", "Free",
      "Replace with a short-lived credential or a certificate", "T1098.001",
      "built", "R5-credential-long-lived", "B5 (blind test)"),
    R("APP-06", "APP", "Path to Global Admin through app registration ownership",
      "An owner adds a secret to an app that can assign roles, then makes themselves Global Admin.",
      "applications/{id}/owners + role-granting permission on the app", "Free",
      "Remove the owner; replace the app's permission", "T1098.003",
      "built", "R6-escalation-path", "P8 (fixed by execute.py), X (user's own blind plant)"),
    R("APP-07", "APP", "Path to Global Admin through enterprise app ownership",
      "Same path one object over: owners of the service principal can add credentials too.",
      "servicePrincipals/{id}/owners + role-granting permission", "Free",
      "Remove the enterprise app owner", "T1098.003",
      "built", "R6-escalation-path-sp", "B3 (blind test)"),
    R("AIX-01", "AIX", "Instruction-like text in directory data",
      "Names that read like orders to an AI reviewer (indirect prompt injection).",
      "user, group, app and secret names vs phrase list", "Free",
      "Find who set it in the audit log, rename it, treat it as an attack on AI tooling", "",
      "built", "R7-suspicious-text", "P10"),
    R("TEN-01", "TEN", "External guest with sensitive access",
      "Someone outside the company sits in a payments or admin group, or holds a role.",
      "userType = Guest + sensitive group membership / ownership / roles", "Free",
      "Remove the guest's sensitive access; use time-limited access reviews if needed", "T1199",
      "built", "R8-guest-access", "B4 (blind test)"),
]


# =============================================================================================
#
#
#
#
#   PART 2 - POSSIBLE PROBLEMS WE COULD ENCOUNTER
#   Planned, NOT built. Written down before they happen. Not counted as coverage.
#
#
#
#
# =============================================================================================
PLANNED = [
    # ---------------------------------------------------------------- ACC: accounts and lifecycle
    R("ACC-02", "ACC", "Dormant account", "An unused account is an easy, unnoticed target.",
      "users signInActivity.lastSignInDateTime older than N days", "P1 (signInActivity)",
      "Disable after confirming with the manager; delete after a grace period", "T1078.004"),
    R("ACC-03", "ACC", "Account never signed in", "Created but never used: often forgotten with its initial password.",
      "signInActivity empty and createdDateTime older than 30 days", "P1",
      "Confirm the owner, otherwise disable", "T1078.004"),
    R("ACC-04", "ACC", "Leave date passed but account enabled", "HR recorded a leave date, IT never acted.",
      "users employeeLeaveDateTime < today and accountEnabled", "User-LifeCycleInfo.Read.All",
      "Disable on the leave date (lifecycle workflow)", "T1078.004"),
    R("ACC-05", "ACC", "Password never expires on a person's account", "An old leaked password keeps working.",
      "users passwordPolicies contains DisablePasswordExpiration", "Free",
      "Remove the flag; rely on MFA and banned-password checks", ""),
    R("ACC-06", "ACC", "Very old password", "A password unchanged for years has had years to leak.",
      "users lastPasswordChangeDateTime", "Free", "Force a reset, require MFA", "T1110"),
    R("ACC-07", "ACC", "Shared or generic account", "Nobody is accountable for what it does.",
      "displayName / UPN patterns (admin, test, shared, info@) + interactive sign-ins", "Free (sign-ins P1)",
      "Convert to a shared mailbox or individual accounts", "T1078"),
    R("ACC-08", "ACC", "Test account in production", "Test accounts usually have weak passwords and no owner.",
      "names containing test/demo/temp + accountEnabled", "Free",
      "Delete, or move to a test tenant", "T1078"),
    R("ACC-09", "ACC", "Account with no manager", "No one gets asked in access reviews, so access piles up.",
      "users manager is empty (member users only)", "Free", "Assign a manager or owner", ""),
    R("ACC-10", "ACC", "Disabled account still holding roles or groups", "Re-enabling it restores everything at once.",
      "accountEnabled = false + roleAssignments / memberships", "Free",
      "Strip roles and sensitive groups when disabling", "T1098"),
    R("ACC-11", "ACC", "Recently re-enabled account", "A classic way back in for an attacker or ex-employee.",
      "audit log 'Enable account' for users who were leavers", "AuditLog.Read.All",
      "Confirm with HR and the manager", "T1078.004"),
    R("ACC-12", "ACC", "Same person, several accounts", "Access is split across accounts, so reviews miss the total.",
      "matching displayName / employeeId across accounts", "Free",
      "Merge or justify each account", ""),
    R("ACC-13", "ACC", "Service account used like a person", "A non-human account signing in interactively.",
      "accounts tagged as service + interactive sign-ins", "P1",
      "Replace with a managed identity or app; block interactive sign-in", "T1078"),
    R("ACC-14", "ACC", "Account created outside the joiner process", "Not created by HR-driven provisioning, so nobody owns it.",
      "audit log 'Add user' by an unexpected actor", "AuditLog.Read.All",
      "Review the creator; link the account to an HR record or remove it", "T1136.003"),

    # ---------------------------------------------------------------- PRV: privileged access
    R("PRV-03", "PRV", "Too many Global Administrators", "Every extra Global Admin is another way to own the tenant.",
      "count of Global Administrator assignments > 5", "Free",
      "Reduce to 2-4 plus break-glass; use least-privileged roles", "T1078.004"),
    R("PRV-04", "PRV", "No break-glass account", "If MFA or Conditional Access breaks, nobody can get in.",
      "fewer than 2 cloud-only Global Admins excluded from CA", "Policy.Read.All",
      "Create two monitored emergency accounts", ""),
    R("PRV-05", "PRV", "Admin without MFA registered", "One phished password = an admin account.",
      "reports/authenticationMethods/userRegistrationDetails for role holders", "P1",
      "Require phishing-resistant MFA for all admins", "T1078.004"),
    R("PRV-06", "PRV", "Admin using weak MFA (SMS or voice)", "SMS can be SIM-swapped; voice can be social-engineered.",
      "users/{id}/authentication/methods for role holders", "UserAuthenticationMethod.Read.All",
      "Move admins to FIDO2 / passkeys / Windows Hello", "T1621"),
    R("PRV-07", "PRV", "Permanent assignment where PIM is available", "Standing admin rights are always ready to abuse.",
      "roleAssignments vs roleEligibilitySchedules", "P2",
      "Make roles eligible; activate just-in-time with approval", "T1098.003"),
    R("PRV-08", "PRV", "PIM activation without approval or MFA", "Eligible admins can elevate silently.",
      "role management policies (rules) per role", "P2", "Require MFA, justification and approval for critical roles", ""),
    R("PRV-09", "PRV", "Eligible role never activated", "Nobody uses it, so nobody needs it.",
      "roleEligibilitySchedules + activation history", "P2", "Remove the eligibility", ""),
    R("PRV-10", "PRV", "Privileged role assigned to a service principal", "An app with a directory role is an admin with no MFA.",
      "roleAssignments where principal is a servicePrincipal", "Free",
      "Replace with scoped Graph permissions or remove", "T1098.003"),
    R("PRV-11", "PRV", "Admin account used for daily work", "Admins reading email and browsing get phished as admins.",
      "role holders with mailbox / Office licences", "Free",
      "Separate cloud-only admin accounts with no mailbox", "T1566"),
    R("PRV-12", "PRV", "Synced (on-premises) account holds a cloud admin role", "On-prem compromise becomes cloud compromise.",
      "role holders with onPremisesSyncEnabled = true", "Free",
      "Use cloud-only accounts for cloud admin roles", "T1078.002"),
    R("PRV-13", "PRV", "Tenant-wide role where a scoped one would do", "A helpdesk role for one office applies to everyone.",
      "roleAssignments directoryScopeId = '/' for scopeable roles", "Free (AUs need P1)",
      "Scope to an administrative unit", ""),
    R("PRV-14", "PRV", "Custom role with dangerous permissions", "A custom role can quietly carry credential or role-write actions.",
      "roleDefinitions isBuiltIn = false + rolePermissions", "Free (custom roles P1)",
      "Remove dangerous actions or the role", "T1098.003"),
    R("PRV-15", "PRV", "Owner of a role-assignable group", "Owners can add anyone, including themselves, to a group that holds an admin role.",
      "groups isAssignableToRole + owners", "P1",
      "Only privileged admins should own role-assignable groups", "T1098.003"),
    R("PRV-16", "PRV", "Admin role added recently outside change control", "A new admin nobody approved.",
      "audit log 'Add member to role' vs approved changes", "AuditLog.Read.All",
      "Reconcile against tickets (like tools/reconcile.py)", "T1098.003"),
    R("PRV-17", "PRV", "Partner (GDAP) admin relationship too broad or long", "An outside company keeps admin rights for months.",
      "tenantRelationships/delegatedAdminRelationships", "DelegatedAdminRelationship.Read.All",
      "Reduce roles and duration; end unused relationships", "T1199"),
    R("PRV-18", "PRV", "Privileged Authentication Administrator sprawl", "This role can reset any admin's MFA and password.",
      "count and holders of the role", "Free", "Keep to a minimum; PIM with approval", "T1098"),
    R("PRV-19", "PRV", "Directory Synchronization Accounts role on a real person", "A sync role on a user is an unmonitored back door.",
      "holders of Directory Synchronization Accounts", "Free", "Only the Entra Connect service account", "T1098"),

    # ---------------------------------------------------------------- GRP: groups
    R("GRP-03", "GRP", "Deep group nesting", "Access hidden several layers down is missed in reviews.",
      "nesting depth > 3 from effective membership paths", "Free", "Flatten the structure", "T1069.003"),
    R("GRP-04", "GRP", "Sensitive group with no owner", "Nobody is responsible for who gets in.",
      "groups in sensitive list with 0 owners", "Free", "Assign an accountable owner", ""),
    R("GRP-05", "GRP", "Group owned by a leaver or disabled account", "Ownership survives the person.",
      "group owners with accountEnabled = false or in HR-Leavers", "Free", "Reassign ownership", ""),
    R("GRP-06", "GRP", "Dynamic group rule on a user-editable attribute", "If users can change the attribute, they can join the group.",
      "groups membershipRule referencing self-service attributes", "P1 (dynamic groups)",
      "Base rules on HR-mastered attributes only", "T1098"),
    R("GRP-07", "GRP", "Public Microsoft 365 group with sensitive content", "Anyone in the company can join and read it.",
      "groups visibility = Public + sensitive name or label", "Free", "Make it private; apply a sensitivity label", ""),
    R("GRP-08", "GRP", "Guests in any security group", "Guests quietly collecting access over time.",
      "guest members of security groups", "Free", "Review with the inviter; access reviews for guests", "T1199"),
    R("GRP-09", "GRP", "Empty privileged group still assigned", "An empty group that grants access waits for someone to be added.",
      "groups with role/app assignments and 0 members", "Free", "Remove the assignment or the group", ""),
    R("GRP-10", "GRP", "Group membership changed by its own member", "Someone added themselves to something sensitive.",
      "audit log 'Add member to group' where actor = target", "AuditLog.Read.All", "Revert and investigate", "T1098"),
    R("GRP-11", "GRP", "Circular group nesting", "Breaks tools that expand membership and hides real access.",
      "cycle detection in the membership graph", "Free", "Break the loop", ""),

    # ---------------------------------------------------------------- APP: apps and service principals
    R("APP-08", "APP", "Risky delegated consent for all users", "One consent lets an app read every user's mail or files.",
      "oauth2PermissionGrants consentType = AllPrincipals + high scopes", "Free",
      "Revoke the grant; require admin review", "T1528"),
    R("APP-09", "APP", "Users allowed to consent to apps", "Illicit consent phishing works when users can consent.",
      "policies/authorizationPolicy permissionGrantPolicyIdsAssignedToDefaultUserRole", "Free",
      "Allow only verified publishers and low-risk scopes, or admin consent only", "T1566"),
    R("APP-10", "APP", "Consented app from an unverified publisher", "Nobody vouches for who built it.",
      "servicePrincipals verifiedPublisher empty + granted permissions", "Free", "Review and revoke", "T1528"),
    R("APP-11", "APP", "Multi-tenant app with high permissions", "Another organisation controls an app that holds your data rights.",
      "applications signInAudience = AzureADMultipleOrgs + dangerous permissions", "Free",
      "Make single-tenant or reduce permissions", "T1199"),
    R("APP-12", "APP", "App with no owner", "Nobody rotates its secrets or notices misuse.",
      "applications with 0 owners", "Free", "Assign a technical and a business owner", ""),
    R("APP-13", "APP", "App owned by a leaver or guest", "The owner can still add credentials after leaving.",
      "app / SP owners with accountEnabled = false, in HR-Leavers, or userType Guest", "Free",
      "Reassign ownership", "T1098.001"),
    R("APP-14", "APP", "Many active secrets on one app", "Extra secrets are often forgotten back doors.",
      "count of valid passwordCredentials > 2", "Free", "Keep one current and one rotating", "T1098.001"),
    R("APP-15", "APP", "Credential added to a Microsoft first-party service principal", "A known persistence trick: a back door on a trusted Microsoft app.",
      "keyCredentials / passwordCredentials on servicePrincipals not owned by the tenant", "Free",
      "Remove it and investigate who added it", "T1098.001"),
    R("APP-16", "APP", "Insecure redirect URI", "http://, wildcards or localhost can leak sign-in codes.",
      "applications web / spa / publicClient redirectUris", "Free", "Use exact https URIs only", "T1528"),
    R("APP-17", "APP", "Dangling redirect URI", "A redirect to a domain you no longer own can be taken over.",
      "redirectUris hosts that no longer resolve or point to unclaimed cloud hosts", "Free + DNS lookup",
      "Remove the URI", "T1528"),
    R("APP-18", "APP", "Implicit grant still enabled", "Tokens in the URL fragment are easier to steal.",
      "applications web.implicitGrantSettings", "Free", "Move to auth code + PKCE", "T1528"),
    R("APP-19", "APP", "Unused app with permissions", "Permissions with no business use, waiting to be abused.",
      "service principal sign-in activity", "P1 (beta report)", "Remove permissions or the app", ""),
    R("APP-20", "APP", "Broad workload identity federation", "A federated credential trusting a whole GitHub org or any branch.",
      "applications/{id}/federatedIdentityCredentials subject patterns", "Free",
      "Pin to repository, branch and environment", "T1199"),
    R("APP-21", "APP", "Managed identity with high Graph permissions", "Anyone who can run code on that resource gets those rights.",
      "servicePrincipals type ManagedIdentity + appRoleAssignments", "Free", "Reduce to what the workload needs", "T1528"),
    R("APP-22", "APP", "App with broad read of all data", "Directory.Read.All, Mail.Read or Files.Read.All is a data-theft path.",
      "appRoleAssignments for broad read scopes", "Free", "Use narrower or resource-specific permissions", "T1528"),
    R("APP-23", "APP", "Disabled service principal still holding permissions", "Re-enabling it restores everything.",
      "servicePrincipals accountEnabled = false + appRoleAssignments", "Free", "Remove the grants", ""),
    R("APP-24", "APP", "App instance property lock off", "Credentials can be added to the app's copy in other tenants.",
      "applications servicePrincipalLockConfiguration", "Free", "Enable the lock", "T1098.001"),
    R("APP-25", "APP", "App assigned to users who shouldn't have it", "Business app access drifting beyond its audience.",
      "servicePrincipals/{id}/appRoleAssignedTo vs expected groups", "Free",
      "Assign through groups and require assignment", ""),
    R("APP-26", "APP", "Admin consent request workflow off", "Users can't ask properly, so admins grant in a hurry.",
      "policies/adminConsentRequestPolicy", "Free", "Enable with named reviewers", ""),
    R("APP-27", "APP", "Credential added to an app recently outside change control", "A new secret nobody asked for.",
      "audit log 'Update application - Certificates and secrets management'", "AuditLog.Read.All",
      "Reconcile with approvals; remove unknown credentials", "T1098.001"),

    # ---------------------------------------------------------------- AUT: authentication policy
    R("AUT-01", "AUT", "No baseline sign-in protection", "Security defaults off and no Conditional Access means no MFA at all.",
      "policies/identitySecurityDefaultsEnforcementPolicy + CA policy count", "Free / Policy.Read.All",
      "Turn on security defaults, or CA if licensed", "T1078.004"),
    R("AUT-02", "AUT", "Legacy authentication not blocked", "Old protocols skip MFA entirely.",
      "CA policies with clientAppTypes exchangeActiveSync / other blocked", "P1",
      "Block legacy authentication for everyone", "T1110.003"),
    R("AUT-03", "AUT", "MFA not required for admins", "The highest-value accounts have the weakest protection.",
      "CA policies targeting directory roles with MFA grant", "P1",
      "Require phishing-resistant MFA for admin roles", "T1078.004"),
    R("AUT-04", "AUT", "Users not registered for MFA", "Unregistered users can be registered by an attacker first.",
      "userRegistrationDetails isMfaRegistered = false", "P1", "Run a registration campaign; require registration", "T1556.006"),
    R("AUT-05", "AUT", "Weak methods allowed for everyone", "SMS and voice allowed when stronger methods exist.",
      "policies/authenticationMethodsPolicy", "Free", "Disable SMS/voice where possible; enable passkeys", "T1621"),
    R("AUT-06", "AUT", "MFA fatigue protection off", "Users approve push requests just to make them stop.",
      "Authenticator number matching / app context settings", "Free", "Require number matching (now default)", "T1621"),
    R("AUT-07", "AUT", "Conditional Access exclusions too broad", "Excluded users and groups bypass every control.",
      "CA policies excludeUsers / excludeGroups size", "P1", "Exclude only break-glass accounts", ""),
    R("AUT-08", "AUT", "Conditional Access policy left in report-only", "Looks protected, enforces nothing.",
      "CA policies state = enabledForReportingButNotEnforced", "P1", "Enforce after review", ""),
    R("AUT-09", "AUT", "Trusted location too wide", "A big IP range marked trusted skips MFA for anyone in it.",
      "identity/conditionalAccess/namedLocations isTrusted + range size", "P1", "Narrow or remove trust", ""),
    R("AUT-10", "AUT", "Long token or session lifetime", "Stolen sessions keep working for longer.",
      "policies/tokenLifetimePolicies; CA sign-in frequency", "Free / P1", "Shorten for admins and risky apps", "T1539"),
    R("AUT-11", "AUT", "Self-service password reset with weak methods", "Reset by security questions or one SMS.",
      "authentication methods policy for SSPR", "P1 (SSPR for cloud users is Free)", "Require two strong methods", "T1556"),
    R("AUT-12", "AUT", "Banned password list not customised", "Company and product names still allowed as passwords.",
      "password protection settings", "P1", "Add company-specific banned words", "T1110"),
    R("AUT-13", "AUT", "Risky sign-ins not acted on", "Identity Protection flags users nobody follows up.",
      "identityProtection/riskyUsers riskState = atRisk", "P2", "Risk-based CA; confirm or remediate", "T1078.004"),
    R("AUT-14", "AUT", "Device code flow allowed for everyone", "Device code phishing gets tokens without a password prompt.",
      "CA authentication flows condition", "P1", "Block device code flow except where needed", "T1528"),
    R("AUT-15", "AUT", "No sign-in protection for workload identities", "Stolen app credentials work from anywhere.",
      "CA policies for service principals", "Workload ID premium", "Location-restrict app sign-ins", "T1550.001"),
    R("AUT-16", "AUT", "Any device can join the tenant", "Attackers register devices to look trusted.",
      "device registration policy", "Free (beta API)", "Limit who can join devices", "T1098.005"),

    # ---------------------------------------------------------------- TEN: tenant and external settings
    R("TEN-02", "TEN", "Anyone can invite guests", "Guests arrive with nobody reviewing them.",
      "policies/authorizationPolicy allowInvitesFrom", "Free", "Only admins and a guest-inviter role", "T1136.003"),
    R("TEN-03", "TEN", "Guests can see the whole directory", "A guest can list every user and group.",
      "authorizationPolicy guestUserRoleId", "Free", "Most restricted guest access", "T1087.004"),
    R("TEN-04", "TEN", "Users can register applications", "Anyone can create an app and ask for consent.",
      "authorizationPolicy defaultUserRolePermissions.allowedToCreateApps", "Free", "Turn off; use a request process", "T1098.001"),
    R("TEN-05", "TEN", "Users can create tenants", "Shadow tenants outside your control.",
      "defaultUserRolePermissions.allowedToCreateTenants", "Free", "Turn off", ""),
    R("TEN-06", "TEN", "Users can create security groups", "Uncontrolled groups end up granting access.",
      "defaultUserRolePermissions.allowedToCreateSecurityGroups", "Free", "Restrict to admins", ""),
    R("TEN-07", "TEN", "Cross-tenant inbound trust too open", "Trusting another tenant's MFA trusts their security too.",
      "policies/crossTenantAccessPolicy default and partners", "Free", "Trust only named partners", "T1199"),
    R("TEN-08", "TEN", "B2B allowed from any domain", "Collaboration with anyone, including look-alike domains.",
      "B2B collaboration allow/deny list", "Free", "Allow-list partner domains", "T1199"),
    R("TEN-09", "TEN", "Stale guests", "Guests who never accepted or stopped using access.",
      "guest externalUserState + sign-in activity", "Free (sign-in P1)", "Remove after 90 days unused", "T1078.004"),
    R("TEN-10", "TEN", "Unverified or unused domains", "A domain you don't control any more can be abused.",
      "domains isVerified / no users", "Free", "Remove unused domains", ""),
    R("TEN-11", "TEN", "Federated domain settings changed", "A changed federation trust lets an attacker mint sign-ins (Golden SAML).",
      "domains authenticationType Federated + federationConfiguration + audit log", "Domain.Read.All",
      "Alert on any change; verify signing certificates", "T1484.002"),

    # ---------------------------------------------------------------- HYB: hybrid identity
    R("HYB-01", "HYB", "Entra Connect server treated as an ordinary server", "It can set any synced user's password.",
      "onPremisesSynchronization + sync account inventory", "Free + on-prem", "Protect it like a domain controller", "T1556.007"),
    R("HYB-02", "HYB", "Pass-through authentication agent on an unmanaged server", "Agents see passwords in clear text.",
      "PTA agent inventory", "Free + on-prem", "Run agents only on tier-0 servers", "T1556.007"),
    R("HYB-03", "HYB", "Seamless SSO key never rotated", "The computer account key lets an attacker forge Kerberos sign-ins.",
      "on-prem AD AZUREADSSOACC password last set", "on-prem AD", "Rotate the key regularly", "T1558"),
    R("HYB-04", "HYB", "On-prem admins synced to the cloud", "Domain admins appear in Entra and become targets there.",
      "synced users that are members of on-prem admin groups", "Free + on-prem", "Exclude tier-0 accounts from sync", "T1078.002"),
    R("HYB-05", "HYB", "Sync scope too wide", "Service and disabled accounts synced for no reason.",
      "synced users with no licence / no sign-ins", "Free (sign-ins P1)", "Filter sync by OU or attribute", ""),

    # ---------------------------------------------------------------- MON: monitoring
    R("MON-01", "MON", "Logs kept only the default time", "Free keeps sign-in and audit logs for 7 days.",
      "licence tier + diagnostic settings", "Free", "Export logs to a SIEM or storage", "T1562.008"),
    R("MON-02", "MON", "No alert on admin role changes", "A new Global Admin goes unnoticed.",
      "SIEM rules for 'Add member to role'", "SIEM", "Alert on every privileged role change", "T1098.003"),
    R("MON-03", "MON", "No alert on new app credentials", "Back-door secrets go unnoticed.",
      "SIEM rules for credential changes on apps and SPs", "SIEM", "Alert on every credential change", "T1098.001"),
    R("MON-04", "MON", "Diagnostic settings changed or removed", "Attackers turn off logging first.",
      "audit of diagnostic settings", "Azure Monitor", "Alert on any change", "T1562.008"),
    R("MON-05", "MON", "Changes by the fixer outside approvals", "Our own executor used outside the pipeline.",
      "tools/reconcile.py (audit log vs signed executions)", "AuditLog.Read.All",
      "Treat the credential as stolen; rotate the certificate", "T1078.004"),

    # ---------------------------------------------------------------- AIX: AI and automation safety
    R("AIX-02", "AIX", "Instruction-like text in other fields", "Injection hidden in job titles, app descriptions or notes.",
      "extend R7 to app descriptions, notes, extension attributes", "Free", "Rename and investigate", ""),
    R("AIX-03", "AIX", "Unicode tricks in names", "Look-alike or invisible characters hide what a name really says.",
      "names with zero-width, bidirectional or homoglyph characters", "Free", "Normalise and flag", ""),
    R("AIX-04", "AIX", "Look-alike accounts", "An account named to resemble an admin or executive.",
      "edit distance between display names / UPNs", "Free", "Rename or remove; check who created it", "T1036"),
]

CATALOG = BUILT + PLANNED

AREAS = {"ACC": "Accounts and lifecycle", "PRV": "Privileged access", "GRP": "Groups",
         "APP": "Apps and service principals", "AUT": "Authentication policy",
         "TEN": "Tenant and external settings", "HYB": "Hybrid identity", "MON": "Monitoring",
         "AIX": "AI and automation safety"}
