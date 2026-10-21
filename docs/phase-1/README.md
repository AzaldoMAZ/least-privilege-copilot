# Phase 1: Real identity data

**Goal:** a test Microsoft Entra ID tenant full of realistic, deliberately messy identity data, and a Python collector that reads all of it through Microsoft Graph into one SQLite file.

**Requirement covered:** Real identity data.

**Status:** Complete (Steps 1–9 done, 21 October 2026)

| Step | What | Status |
|---|---|---|
| 1 | Get the lab tenant | Done |
| 2 | Lock down the tenant | Done |
| 3 | GitHub repo with secret scanning from day one | Done |
| 4 | Explore Microsoft Graph in Graph Explorer | Done |
| 5 | Register two apps: temporary seeder (write), permanent collector (read-only) | Done |
| 6 | `seed.py`: create 60 users, groups, nested groups and roles; roll back; verify | Done |
| 7 | Plant the mess on purpose, write `answer_key.md` | Done |
| 8 | `collect.py`: Graph → SQLite, with paging and throttling handled | Done |
| 9 | Phase review, retire the seeder, push | Done |

---

## Step 1: Get the lab tenant

**Why:** the tenant is the lab company's identity directory: users, groups, roles and apps. Everything in the project lives inside it. Using a real Entra ID tenant through Microsoft Graph, rather than made-up files, is what makes the data real.

**Key idea: tenant vs subscription.** The *tenant* is the directory. The *subscription* is the billing account for paid Azure services. They're separate: a subscription can expire while the tenant keeps working, and this project only needs the tenant.

### What happened

1. **New Azure free account: blocked.** The card had already been used for an earlier Azure free account. Azure allows one free account per person and checks the card and phone number.
2. **New tenant from an older Microsoft account: blocked.** *Manage tenants → Create* showed: *"Customers must own a paid license to create Microsoft Entra Workforce tenant."* On Entra ID Free, a new workforce tenant can't be created. The *External* option is for customer sign-ins (CIAM), not a company's staff.
3. **Final route: reused that account's existing, nearly empty tenant** (1 user, 0 groups, 0 apps, Entra ID Free) and renamed it **TechsaConnect Lab** (*Entra ID → Overview → Properties → Name*). Renaming changes only the display name. The tenant ID and the `.onmicrosoft.com` domain can't change.

**Trade-off accepted:** the primary domain is derived from a personal email address, so lab users' sign-in names contain it. Mitigation: redact it in screenshots, and the tool masks the domain in its own reports.

### Confirmed

- **Global Administrator:** *Roles & admins → Global Administrator → Assignments* lists the lab owner account, *Type: User, Scope: Directory* (whole tenant). Needed to grant admin consent to apps in Step 5. An earlier panel showed "Your role: No results", so checking beat assuming.

![Global Administrator assignment](evidence/step1-global-admin-redacted.png)

### Tenant facts discovered

- **Sign-in history needs a paid licence.** Tenant details showed *"Sign-ins from last 30 days: Microsoft Entra ID Premium required."* On Free, last-sign-in times aren't available, which affects dormant-account detection. Decision deferred to the start of Phase 2 (likely the Entra ID P2 trial).
- **Data location:** country is South Africa, but the primary copy of directory data is stored in *EU Model Clause compliant datacenters*. Where identity data lives is a real compliance question (for example under POPIA), and it's fixed when a tenant is created.
- **First finding in my own tenant:** the lab owner is a **standing Global Administrator** (permanent, always on). It's needed to build the lab, so it stays, protected by strong MFA (Step 2). The engine should still flag it in Phase 2, with the assumption that it's a deliberate lab-owner account.

---

## Step 2: Lock down the tenant

**Why:** the Global Admin is the master key. It gets protected before any users, apps or secrets are added. This is the *Preparation* phase of NIST SP 800-61.

### 2a: Security defaults: already enabled

*Entra ID → Overview → Properties → Manage security defaults* → **Enabled**. As I understand it, security defaults require MFA registration for all users, always require MFA for admins, block legacy authentication (old protocols that can't do MFA), and require MFA for admin portals. Larger organisations replace it with Conditional Access policies, which need Entra ID P1. On Free, security defaults is the right choice.

Also on that page: *Access management for Azure resources* stays **No**. Turning it on would give the Global Admin extra rights over every Azure subscription, which isn't needed.

![Security defaults enabled](evidence/step2a-security-defaults-enabled.png)

### 2b: Two-step verification on the admin account: turned on

The Global Admin is a personal Microsoft account, so its sign-in security is managed on the Microsoft account itself (*account.microsoft.com → Security → Manage how I sign in*), not in the tenant.

- Before: two-step verification **OFF**. A stolen password, or access to the recovery email, was enough to sign in as Global Admin.
- After: two-step verification **ON**, with Microsoft Authenticator added. A passkey (Windows Hello) was already registered.

| Method | Strength | Why |
|---|---|---|
| Passkey (Windows Hello) | Strongest | Phishing-resistant: only works on the real Microsoft site |
| Authenticator push | Strong | Can be abused by MFA-fatigue spam. Never approve a sign-in you didn't start |
| Email code | Weakest | Anyone in the mailbox gets the code, so the mailbox needs strong 2FA too |
| SMS (not used) | Weak | Vulnerable to SIM swap |

**Lesson:** an account is only as strong as its easiest way back in.
**Open item:** generate the account recovery code and store it offline.

### 2c: Budget alert: not needed

*portal.azure.com → Subscriptions* → **0 of 0** (status filter: all). With no subscription, nothing in the lab can generate a cost. Everything used (users, groups, app registrations, Graph) is part of Entra ID Free. Rule: if a subscription is ever added, set a budget alert the same day.

![No subscriptions](evidence/step2c-no-subscriptions.png)

---

## Step 3: GitHub repo with secret scanning from day one

**Why now, before any code:** the first scripts handle client secrets. Protection goes in before the first secret exists, not after the first leak.

- `.gitignore`: Python template, plus project rules that keep `.env*` files (except `.env.example`), keys and certificates, the local tenant database (`data/`), logs and raw exports out of Git.
- `tools/scan_secrets.py`: pre-commit scanner. Blocks commits containing Entra client secrets, GitHub tokens, private keys, secret/password assignments, tenant IDs, personal email addresses or real `.onmicrosoft.com` domains. It prints only masked previews, never the real value.
- `tools/install_hook.py`: installs the scanner as `.git/hooks/pre-commit`. Hooks aren't uploaded to GitHub, so it has to run once per clone.
- **Second layer:** GitHub secret scanning with push protection, because a local hook can be skipped with `--no-verify`.

### Setup and first commit

- **Virtual environment** (`python -m venv .venv`): a private Python setup for this project only, git-ignored.
- **Dependencies:** 3 requested libraries pulled in 8 more (11 total), including PyJWT, which reads the JWT access tokens Microsoft issues, and cryptography. Even a small project has a software supply chain, so dependencies are listed explicitly in `requirements.txt`.
- **Safe Git identity:** commits use GitHub's private noreply email, because commit metadata in a public repo is readable by anyone and a file scanner can't see it. GitHub is also set to block pushes that would expose the real email.
- **First commit:** staged files were reviewed first (11 files, no `.env`, no `.venv`). The hook ran automatically (*11 file(s) checked, nothing found*) before Git saved the commit.

### GitHub Secret Protection and push protection: on

*Repo → Settings → Advanced Security → Secret Protection.* Both are enabled (the page shows **Disable** buttons, meaning they're currently on):

- **Secret Protection:** GitHub continuously scans the repo for known secret formats and alerts on them. For public repos, it also notifies the provider whose secret leaked so it can be revoked.
- **Push protection:** blocks a push that contains a supported secret type before it lands on GitHub. Unlike the local hook, it runs on GitHub's side, so it can't be skipped from a laptop.

![Secret Protection and push protection on](evidence/step3e-secret-protection-on.png)

**Result:** two independent layers (local pre-commit hook + server-side push protection). A single mistake isn't enough to publish a secret.

---

## Step 4: Explore Microsoft Graph in Graph Explorer

**Why:** the collector (Step 8) will ask Graph for users, groups, roles and apps. Sending those requests by hand first shows the real shape of the data and what each kind of failure looks like.

**Key ideas**

- **Request anatomy:** `GET https://graph.microsoft.com/v1.0/users`: method (`GET` reads), version (`v1.0` stable, `beta` can change), resource (`/me`, `/users`, `/organization`, …).
- **Delegated vs application access:** Graph Explorer acts *as the signed-in user* (delegated). It can do only the overlap of what the user may do and what the user consented to for that app. The seeder and collector will use *application* access: they act as themselves, limited to what an admin granted them.
- **Tenant targeting:** with a personal Microsoft account as admin, open Graph Explorer as `.../graph-explorer?tenant=<primary-domain>` so it queries the tenant, not the personal account.

### Results from my own tenant

| Request | Result | What it taught |
|---|---|---|
| `/v1.0/me` | **200 OK** | One user object (`$metadata#users/$entity`). Graph returns a default subset of fields; others need `$select` |
| `/v1.0/users` pasted in the browser address bar | **`InvalidAuthenticationToken`: "Access token is empty."** | No token = Graph doesn't know who's asking. **Authentication** failure. The collector must send a token on every request |
| `/v1.0/user` (typo) | **400 `BadRequest`**: "Resource not found for the segment 'user'." | The request itself was wrong. Graph doesn't guess |
| `/v1.0/users` | **403 `Authorization_RequestDenied`**: "Insufficient privileges…" | Signed in as Global Admin and still refused: the app hadn't been consented `User.Read.All`. **Authorization** failure. Admin power doesn't flow into apps automatically |
| `/v1.0/users` after consenting `User.Read.All` | **200 OK** | A collection (`$metadata#users`) inside a `value` list |
| `/v1.0/organization` | **200 OK**: `displayName: "TechsaConnect Lab"` | Proves which tenant is being queried. The collector will record this with every snapshot |
| `/v1.0/users?$select=displayName,accountEnabled,signInActivity` | **403 `Authentication_RequestFromNonPremiumTenantOrB2CTenant`**: "Tenant is not a B2C tenant and doesn't have premium license" | Permission granted, still blocked: a **licence** limit. Entra ID Free can't return last sign-in times |

![401: no token](evidence/step4b-401-no-token.png)

![403: not consented](evidence/step4b-403-forbidden.png)

![403: premium licence needed for signInActivity](evidence/step4d-signin-activity-needs-premium.png)

### Lessons

- **Only consent to what the current query needs.** Graph Explorer offered one-click consent to `Directory.ReadWrite.All` and `Organization.ReadWrite.All`. That ease is exactly how real tenants end up with over-powered apps.
- **Tokens carry the permissions they were issued with.** After a consent change, get a fresh token (re-run, or sign out and in).
- **Three different causes of a 403:** missing consent, missing licence, missing role. The error code tells them apart.

### Decision carried into Phase 2

Dormant-account detection can't use `signInActivity` on the Free tier. Options: start the Entra ID P2 trial right before Phase 2, fall back to free-tier signals (`accountEnabled`, `createdDateTime`, `lastPasswordChangeDateTime`, directory audit events), or both. Either way, each finding records which data it was based on, as part of its stated assumptions.

---

## Step 5: Register the two apps

**Why:** the scripts sign in to Graph **as themselves** (application access, no user). Each job gets its own identity with only the permissions it needs, so the read-only collector never holds write power.

**Key ideas:** an *app registration* is the app's definition. Its *service principal* (enterprise application) is its identity inside the tenant: a **non-human identity**. A *client secret* is its password, shown once and stored only in `.env`.

### Both apps

| | lpc-collector | lpc-seeder |
|---|---|---|
| Purpose | read the directory for the engine | create the fake company (Steps 6–7) |
| Account type | single tenant | single tenant |
| Redirect URI | none (no human sign-in) | none |
| Graph application permissions | User.Read.All, Group.Read.All, RoleManagement.Read.Directory, Application.Read.All, AuditLog.Read.All | User.ReadWrite.All, Group.ReadWrite.All, RoleManagement.ReadWrite.Directory, Application.ReadWrite.All |
| Default `User.Read` (delegated) | removed, no purpose | removed |
| Secret lifetime | 90 days | planned **7 days**; actually ~90 days after the Step 5 re-creation (found in Step 8, secret deleted in Step 9) |
| Lifetime of the app | permanent | temporary: secret deleted in Step 9 |

**Least-privilege decisions**

- **Directory.Read.All dropped** from the collector's original plan: it's broader than needed, and the five specific permissions cover every need.
- **Default `User.Read` removed** from both: neither app ever signs in a person. An unused permission is exactly what the engine flags elsewhere.
- **The seeder is a deliberate privilege-escalation path.** `RoleManagement.ReadWrite.Directory` can assign any role, including Global Administrator, and `Application.ReadWrite.All` can add credentials to any app. Controls: short-lived secret (planned), retired after seeding, and the Phase 2 engine should flag it if it's still present.
- **Admin consent** was granted only after reviewing each list. Adding permissions only *requests* them; consent is what makes them live. Changing permissions later forces fresh consent.
- **Known trade-off:** client secrets instead of certificates, for simplicity. Revisit in the Phase 4 hardening review.

![Collector permissions before consent](evidence/step5b-collector-permissions-before-consent.png)

![Collector permissions granted](evidence/step5b-collector-permissions-granted.png)

![Seeder permissions before consent](evidence/step5e-seeder-permissions-before-consent.png)

### Proving each identity: `tools/check_auth.py`

Uses MSAL's **client credentials flow** (client ID + secret → access token, scope `https://graph.microsoft.com/.default`), reads the permissions written in the token's `roles` claim, and calls `GET /users?$top=1`. It never prints the secret or the token.

| | Collector | Seeder |
|---|---|---|
| Signed in (application access, no user) | ✅ | ✅ |
| Token lifetime | 3599 s | 3599 s |
| Token tenant matches `.env` | True | True |
| Permissions inside the token | the 5 granted, nothing extra | the 4 granted, nothing extra |
| `GET /users?$top=1` | 200 OK | 200 OK |

The token, not the portal, is the proof of what an identity can actually do.

![Collector sign-in](evidence/step5d-collector-auth-success.png)

![Seeder sign-in](evidence/step5e-seeder-auth-success.png)

### Lessons from getting `.env` right

- `git check-ignore` passing proves the *rule* exists, not that the file does.
- Unsaved edits, a leftover placeholder, then a wiped secret line: the script's input validation (rejecting empty and `your-…` values) turned each one into a clear message instead of a confusing Microsoft error.
- A secret Value is shown once and can never be read back, not even by a Global Admin. If it's lost, delete it and create a new one. Only the **Value** goes in `.env`; the Secret ID is just a label.

### Scanner false positive fixed

`secret = os.getenv(...)` in `check_auth.py` was blocked as a "secret assignment". Values that look like code loading a secret (brackets, `getenv`, `environ`) are now ignored. Re-tested: the helper passes and all 7 planted fake secrets are still blocked. Detection rules need tuning in both directions, which is a lesson for the Phase 2 engine too.

## Step 6: Build the clean TechsaConnect Lab company

The engine needs a realistic directory to analyse. Step 6 builds a **clean, sensible** baseline company; Step 7 plants problems on purpose and records them in `answer_key.md`, so every finding can be checked against a known truth.

### The design (`seeding/company.py`, data only)

| Item | What was built |
|---|---|
| People | 60 fake employees, 4 offices (JHB HQ, PTA, CPT, DBN), 7 departments, employee IDs `TCL-1001`… |
| Reporting tree | 59 manager links under the CEO (Azaldo Mazibuko) |
| Groups | 13 security groups: 7 `DEPT-*`, `All-Staff` (nests the 7 department groups), `Managers`, `Finance-Payments-Create`, `Finance-Payments-Approve`, `IT-Helpdesk`, `IT-Admins` |
| Admin roles | Helpdesk Administrator → 3 Helpdesk Technicians; User Administrator → IT Manager |

Roles are assigned to individual users because role-assignable groups need Entra ID P1. Every seeded user carries `companyName = TechsaConnect Lab (seeded)` so seeded objects can always be told apart from real ones.

The seeded CEO is a **separate everyday account** from the lab-owner Global Administrator. Separating daily and admin accounts is standard practice, and it means the engine must identify people by account, not by display name.

### Code

| File | Purpose |
|---|---|
| `lpc/graph.py` | Shared Graph client: app sign-in with token refresh, retries on 429 (honours `Retry-After`) and 5xx, short 404 retry for replication delay, paging via `@odata.nextLink` |
| `seed.py` | Creates users → managers → groups → memberships → roles as `lpc-seeder` |
| `teardown.py` | Rollback plan: deletes only what the manifest says `seed.py` created, after re-checking each live object |
| `tools/verify_seed.py` | Read-only check as `lpc-collector` that the live tenant matches the design |

### Safety (the "safe execution" requirement)

- **Dry run by default**; writes need `--apply` **and** a typed `APPLY` (teardown: `DELETE`).
- **Idempotent**: checks before creating; a re-run creates nothing twice.
- **Manifest** (`seed_manifest.json`) records every created object ID; **audit log** (`logs/seed_log.jsonl`) records every action, skip and failure. Both are git-ignored.
- **Rollback with re-checks**: teardown skips (and keeps on the manifest) anything that no longer looks seeded, refuses a tenant mismatch, and deletes in the order roles → groups → users. Deleted objects stay in Entra's recycle bin for 30 days.
- **Passwords**: random 24 characters, force change at next sign-in, never printed or stored.

### Results

| Stage | Result |
|---|---|
| Offline test (fake Graph) | dry run 0 writes; cancelled apply changed nothing; apply 226 actions; re-run 0 created; teardown deleted 76, left the owner alone, skipped a tampered user |
| 6a: Dry run on the real tenant | full plan, `failed=0`, zero writes (audit log: 1,130 `would_create` entries across 5 dry runs, no failures) |
| 6b: Apply | `created=226 would_create=0 already existed=0 failed=0` |
| 6c: Verify as the collector | **6/6 PASS**: 60/60 users, all enabled, 59 manager links, 13/13 groups, 90 memberships, 4/4 role assignments |

![Seed apply](evidence/step6b-seed-apply-success.png)

![Verify as collector](evidence/step6c-verify-collector-6of6.png)

**Portal check:** Entra admin center → Users shows **61 users found** = 60 seeded + the lab owner. Note the **two "Azaldo Mazibuko" rows**: one is the seeded CEO (everyday account, no admin role), the other is the lab-owner Global Administrator. Same display name, different accounts: exactly why the engine must key on object ID / UPN, never on display name. (Admin account and tenant domain redacted.)

![Portal users list](evidence/step6d-portal-users-redacted.png)

### Lessons

- **Don't let a tool grade its own work.** The seeder's success message came from the seeder. Verification ran as a *different*, read-only identity, which also proves the collector can see everything the Copilot will need.
- **The scanner works on the author too:** an example domain in a help message was blocked and replaced with a placeholder.
- **AI editors are a leak path:** `.gitignore` protects GitHub, not Cursor. `.cursorignore` keeps `.env`, data, logs and manifests away from AI features.

## Step 7: Plant known problems and write the answer key

The risk engine needs something to find, and a way to be graded. Eight realistic misconfigurations were planted **by hand in the Entra admin center**, so each one was seen being created. Each one is written down in [`answer_key.md`](../../answer_key.md) with its severity and the assumptions behind it. The answer key also lists four legitimate items that must **not** be flagged, so false alarms can be measured as well as catches.

| ID | Planted problem | How it was planted |
|---|---|---|
| P1 | Leavers still active | New group `HR-Leavers` holding Johan Botha and Tumelo Sithole. Both accounts left enabled, and Tumelo keeps `Finance-Payments-Create` |
| P2 | Excessive admin role | Refilwe Moloi (sales rep) given **User Administrator** |
| P3 | Developer with Global Admin | Priya Naidoo (Software Developer) given **Global Administrator** |
| P4 | SoD conflict, direct | Bongani Ndlovu (Payments Clerk) added to `Finance-Payments-Approve` |
| P5 | SoD conflict, hidden by nesting | New group `Finance-Month-End` (holding Fatima Ebrahim) added *inside* `Finance-Payments-Approve` |
| P6 | Over-privileged app | App `HR-Sync` given **Directory.ReadWrite.All** with admin consent |
| P7 | Secret about to expire | `HR-Sync` secret set to expire 7 days after planting |
| P8 | Escalation path to Global Admin | App `Legacy-Automation` given **RoleManagement.ReadWrite.Directory**, owned by Thabo Letsoalo (Support Agent) |

![Leaver still enabled](evidence/step7a-leaver-still-enabled.png)

*P1: Tumelo is on HR's leavers list, but Account enabled is still Yes, with his job, department and manager unchanged.*

![User Administrator holders](evidence/step7b-user-admin-sales-rep-redacted.png)

*P2: the same role held by the IT Manager (legitimate) and a sales rep (planted). The role is the same, so the engine has to judge it against the job. Sign-in names redacted.*

![Global Administrator holders](evidence/step7c-global-admin-developer-redacted.png)

*P3: two Global Administrators, the lab owner (deliberate) and a developer (planted).*

![Approvers: direct members](evidence/step7e-approve-direct-members.png)

![Approvers: all members](evidence/step7e-approve-all-members.png)

*P5: Direct members shows 3 people and a group. All members (transitive) reveals Fatima Ebrahim. A review of direct membership alone misses her.*

![HR-Sync permissions](evidence/step7f-hr-sync-directory-readwrite.png)

*P6: an app that only needs to read users holds Directory.ReadWrite.All, with admin consent granted.*

![Legacy-Automation permissions](evidence/step7h-legacy-automation-rolemanagement.png)

![Legacy-Automation owner](evidence/step7h-legacy-automation-owner-redacted.png)

*P8: the app can assign any directory role, and a Support Agent owns it. Owner → adds a secret → signs in as the app → makes himself Global Administrator. Thabo holds no admin role, so a role-only review misses the path.*

### Verification

`tools/verify_plant.py` signs in as the read-only collector and runs 18 checks against the live tenant: every planted problem (including that Fatima is *not* a direct approver but *is* an effective one, and that Thabo holds no role himself), and the four legitimate items.

![verify_plant.py 18 of 18](evidence/step7i-verify-plant-18of18.png)

*18/18 checks passed. Nothing was changed.*

### Lessons

- **Effective access is not the same as direct access.** The portal's Direct members and All members tabs show it plainly: P5 is invisible in one and obvious in the other.
- **The most dangerous path involved no admin role at all.** P8 runs through app ownership and an app permission, so role reviews alone miss it.
- **Grade both ways.** An answer key with "must not flag" items measures false alarms as well as catches.
- **Secrets pages: take screenshots only after reloading.** A secret's value is displayed once at creation, so a screenshot taken straight after creating it can capture part of it.
- **Hand-made objects aren't in the seed manifest,** so `teardown.py` won't remove them. The answer key records how to undo each one.

## Step 8: The collector (`collect.py`)

The engine shouldn't query Microsoft live for every question. `collect.py` signs in as the **read-only** collector and copies the tenant into a local SQLite file (`data/tenant.db`, git-ignored). The engine reads that snapshot: fast, offline, repeatable, and comparable over time.

### Design

| Decision | Why |
|---|---|
| Read-only identity only | The collector can't change the tenant, even by mistake |
| **Snapshots**, never overwrites | Every run gets a new `snapshot_id`, so runs can be compared ("what changed since last week?"), the basis of access reviews |
| **Provider-neutral schema** (`lpc/db.py`) | Tables are named after identity concepts (`identities`, `groups`, `memberships`, `roles`, `role_assignments`, `apps`, `app_credentials`, `app_owners`, `service_principals`, `app_permissions`), each with a `provider` column (`entra`). An Okta collector can fill the same tables later |
| **Direct memberships only** | Effective (nested) membership is left for the engine to compute, so the engine has to prove it can find P5 by itself |
| **Credential metadata only** | Name, type, start and end dates. Secret values are never returned by Graph, and the 3-character `hint` Graph does return is deliberately **not stored** |
| App permissions for **our own** apps | Service principals whose owner organisation is this tenant. Microsoft's ~160 built-in service principals are recorded but their grants are out of scope |
| Paging and throttling | Handled by `lpc/graph.py` (`@odata.nextLink`, HTTP 429 + `Retry-After`) |
| Failure handling | A failed run marks its snapshot `failed`, so the engine only ever reads `complete` snapshots |

### Result

![collect.py snapshot](evidence/step8a-collect-snapshot.png)

*Snapshot #1: 507 rows. Every count reconciles with Steps 6 and 7: 61 users (60 + lab owner), 15 groups (13 + 2 planted), 95 direct memberships (90 + 5 planted), 7 role assignments (4 + 2 planted + lab owner), 11 app permissions (collector 5, seeder 4, HR-Sync 1, Legacy-Automation 1).*

`tools/inspect_db.py` prints the snapshot as readable tables, offline. Every planted problem is visible in the raw data, and Fatima is correctly **absent** from the approvers' direct members:

![inspect_db.py](evidence/step8b-inspect-db.png)

### The collector caught a real documentation error

The credentials table showed **`lpc-seeder` secret expires 2027-01-15 (85 days left)**. The plan and the docs said 7 days. When the seeder secret had to be recreated in Step 5, it was given ~90 days. The most powerful identity in the lab had a long-lived secret while the documentation said otherwise. **Lesson: trust the data, not the docs.** This is exactly the class of drift the project exists to catch.

## Step 9: Phase review and retiring the seeder

**Retire the seeder.** Its job (Steps 6–7) is done, and a powerful secret with 85 days left is exactly what the engine is meant to flag.

1. Deleted the `lpc-seeder` client secret in the portal.
2. Cleared `SEEDER_CLIENT_SECRET` in `.env` (done without printing any values).
3. **Proved it with data:** a new snapshot shows only two credentials left (HR-Sync, which is planted, and lpc-collector). The seeder app and its consented permissions still exist, but nobody can authenticate as it.

![Seeder secret removed](evidence/step9-seeder-secret-removed.png)

If the seeder is ever needed again (for example for `teardown.py`), create a fresh **7-day** secret, use it, and delete it again.

### Requirements check (Phase 1 scope)

| Requirement | Phase 1 evidence |
|---|---|
| Real identity data | A real Entra ID tenant with 60 seeded identities, 8 planted problems, and a read-only collector snapshotting it through Microsoft Graph |
| Risk detection | Ground truth ready: `answer_key.md` (P1–P8, N1–N4). Detection itself is Phase 2 |
| Human approval | Every write so far was a human action: typed `APPLY` / `DELETE`, or a click in the portal |
| Safe execution | Dry run by default, idempotency, manifest rollback, tenant guard, re-check before delete, JSONL audit log |
| AI security controls | Read and write identities separated; the Copilot will only ever get the read-only collector. `.cursorignore` keeps secrets from AI editors |

### Carried into Phase 2

- Detect P1–P8 from the snapshot alone, including nested membership (P5) and the ownership path (P8). Report N1–N4 as clean.
- Decide the dormant-account approach without premium sign-in data.
- Check whether built-in roles can now be assigned to groups on the free tier (the portal suggests so).
- Flag the retired-but-still-consented `lpc-seeder` as informational.
