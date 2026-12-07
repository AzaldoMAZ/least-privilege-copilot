# Least-Privilege Copilot

An AI-assisted Identity and Access Management (IAM) analyst for Microsoft Entra ID. It reads a tenant through Microsoft Graph, works out what each identity can really do, flags risky access, and proposes least-privilege fixes. A human must approve every fix before it runs.

> **Status: Phase 3 of 4 complete.** The lab tenant, read-only collector and deterministic risk engine (**8/8 caught, 0/4 false alarms**) are joined by the Copilot: Claude explains every finding (**10/10, 0 wrong concerns**) while the rules choose the fix, a human approves each one (with 10-day exceptions that expire), and a separate executor identity applied the first real fix, verified by the read-only collector and Entra's own audit log. See [Phase 3](docs/phase-3/README.md) and [Roadmap](#roadmap).

## The problem

Access in a directory drifts over time. People change roles and keep their old groups. Leavers stay enabled. Apps get broad Graph permissions "temporarily". Nested groups quietly hand out admin rights that nobody listed directly. Reviewing this by hand in the portal is slow and misses indirect access.

Least-Privilege Copilot aims to:

1. Collect a tenant's identities, groups, memberships, role assignments and app permissions into a local snapshot.
2. Run deterministic rules (no AI) to find excessive permissions, dormant accounts, risky group memberships, segregation-of-duties (SoD) conflicts and potential privilege-escalation paths.
3. Use an LLM only to explain each finding and draft a fix. The AI suggests. It never acts.
4. Apply a change only after human approval, through a safe executor that does a dry run, checks permissions, has a rollback plan and writes an audit log.

### Detected is not exploitable

A detected attack path is a hypothesis, not proof. Every finding will record its evidence, the assumptions that must hold for it to work, what was not checked (for example, Conditional Access or MFA strength) and a confidence level:

| Confidence | Meaning |
|---|---|
| Potential | The directory data shows the path could exist |
| Likely | The common blockers that can be read were checked |
| Validated | Tested safely end to end, in the lab tenant only |

## Architecture

<p align="center">
  <img src="docs/images/01-architecture.png" alt="Least-Privilege Copilot architecture" width="900">
</p>

*Figure 1. Architecture after Phase 1. Dashed boxes are built or planned, and the blue box is the current focus. Two separate app identities sign in with the OAuth 2.0 client credentials flow: a temporary write identity (`lpc-seeder`, now retired) built the lab, and a permanent read-only identity (`lpc-collector`) is the only one the engine and Copilot use. Approved changes return to Entra ID only through human approval and the safe executor.*

## What is implemented (Phases 1 and 2)

| Component | What it does | Verified |
|---|---|---|
| Lab tenant | Entra ID Free workforce tenant, security defaults on, MFA on the admin, no Azure subscription attached (zero cost) | Yes |
| `lpc/graph.py` | Shared Graph client: client credentials sign-in through MSAL, token refresh before expiry, retries on 429 and 5xx (honours `Retry-After`), short 404 retry for Entra replication delay, `@odata.nextLink` paging. It never prints secrets or tokens | Yes, used by every script below |
| `tools/check_auth.py` | Signs in as one app, decodes the token's `roles` claim, checks the `tid` against `.env`, and calls `GET /users?$top=1` | Yes, both apps |
| `seeding/company.py` | Data-only design of a fictional 60-person company: 4 offices, 7 departments, a manager tree, 13 security groups (including nested groups), and baseline admin roles | Yes |
| `seed.py` | Builds that company through Graph. Dry run by default, idempotent, records created objects in a manifest, writes a JSONL audit log | Yes, 226 objects created, 0 failed |
| `teardown.py` | Rollback. Deletes only objects listed in the manifest, after re-checking that each live object still looks seeded | Offline test only (see [Testing](#testing-and-verification)) |
| `tools/verify_seed.py` | Read-only check, run as the collector, that the live tenant matches the design | Yes, 6/6 checks passed |
| `answer_key.md` | Ground truth for grading: 8 planted misconfigurations (leavers, excessive roles, direct and nested SoD conflicts, an over-privileged app, an expiring secret, an app-ownership escalation path) plus 4 legitimate items that must not be flagged | — |
| `tools/verify_plant.py` | Read-only check, run as the collector, that every answer-key item is live in the tenant | Yes, 18/18 checks passed |
| `collect.py` + `lpc/db.py` | Read-only collector: snapshots users (with managers), groups, direct memberships, role definitions and assignments, app registrations, credential **metadata** (never values or hints), app owners, service principals and app permissions into a provider-neutral SQLite schema. Every run is a new snapshot | Yes, 507-row snapshot |
| `tools/inspect_db.py` | Prints the latest snapshot as readable tables, offline | Yes |
| `tools/scan_secrets.py` + `install_hook.py` | Pre-commit hook that blocks client secrets, tokens, private keys, tenant IDs, personal emails and real `*.onmicrosoft.com` domains | Yes |

### Least-privilege app identities

The collector has five read-only Microsoft Graph application permissions. Each one has admin consent, and nothing else is granted.

![Collector API permissions with admin consent](docs/images/02-collector-graph-permissions-admin-consent.png)

*Figure 2. `lpc-collector` in Entra ID → App registrations → API permissions. These are application permissions, not delegated ones, so the app signs in as itself with no user.*

What a portal page says is not proof. The proof is the permissions written into the token that Entra issues:

![Collector token roles claim](docs/images/03-collector-token-roles-claim.png)

*Figure 3. `python tools/check_auth.py collector`. The token's `roles` claim holds exactly the five granted permissions, the tenant ID in the token matches `.env`, and Graph answers `200 OK`.*

| App | Graph application permissions | Secret lifetime | Purpose |
|---|---|---|---|
| `lpc-collector` | `User.Read.All`, `Group.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `AuditLog.Read.All` | 90 days | Permanent, read-only. The only identity the Copilot will use |
| `lpc-seeder` | `User.ReadWrite.All`, `Group.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All` | ~90 days (see note) | Temporary. Built the lab, then **retired**: its secret was deleted at the end of Phase 1 |

The seeder is deliberately powerful (`RoleManagement.ReadWrite.Directory` alone is a path to Global Administrator). That's why it's a separate identity, and why it was retired rather than reused. **Note:** the plan was a 7-day secret, but when the secret was recreated in Step 5 it was given ~90 days. The collector's own snapshot exposed the mismatch (85 days left on a write identity), which brought the retirement forward. The secret is now deleted, and if the seeder is ever needed again (for example for `teardown.py`), it gets a fresh 7-day secret that is deleted after use.

### Seeding the lab company

`seed.py` runs five ordered stages: users → managers → groups → memberships (including nested groups) → admin role assignments.

![seed.py apply result](docs/images/04-seed-apply-result.png)

*Figure 4. `python seed.py --apply` against the lab tenant: 60 users, 59 manager links, 13 groups, 90 memberships and 4 role assignments (226 objects), with 0 failures.*

### Independent verification

The seeder's own success message is not treated as proof. `verify_seed.py` signs in as the **read-only collector**, a different identity, and compares the live tenant with `seeding/company.py`:

![verify_seed.py output](docs/images/05-verify-seed-collector.png)

*Figure 5. Every check passed. This also proves the collector can already read everything the next step (`collect.py`) needs, without write access.*

![Entra users list](docs/images/06-entra-users-portal-redacted.png)

*Figure 6. Entra admin center → Users: 61 users, which is 60 seeded plus the lab owner. There are two "Azaldo Mazibuko" accounts: the seeded CEO (an everyday account with no admin role) and the lab-owner Global Administrator. They share a display name but are different accounts, so the engine has to identify people by object ID or UPN. Sign-in names and the admin account are redacted.*

## Risk engine (Phase 2)

`engine.py` reads the latest snapshot and `policy.toml`, runs six deterministic detectors (no AI), and writes `data/findings.json`. It never talks to Microsoft and never changes anything.

| Rule | Detects | How |
|---|---|---|
| R1 | Leavers still active | Members of HR's leaver group whose accounts are still enabled. High if they still hold roles or SoD-relevant groups |
| R2 | Admin roles that don't match the job | Every role assignment compared with `roles.allowed_by_job_title` in the policy. Roles granted to groups are expanded to their effective members. Approved owner accounts (object IDs in `.env`) are reported as Info |
| R3 | Segregation-of-duties conflicts | People who are **effective** members of both sides of a conflicting group pair. Flags "hidden by nesting" when a nested group is involved |
| R4 | Over-privileged apps | Apps holding dangerous Microsoft Graph application permissions. The project's own tool identities are reported as Info |
| R5 | Credentials expiring or expired | App secrets or certificates within the warning window (30 days), or already expired |
| R6 | Escalation paths | Users who **own** an app that can assign directory roles, so they could reach Global Administrator without holding any role |

**Effective access** (`lpc/access.py`): the collector stores only direct memberships. The engine follows groups inside groups breadth-first, with loop protection, and keeps the shortest path for each person, so every finding can say *how* access is reached:

```text
Fatima Ebrahim -> Finance-Month-End -> Finance-Payments-Approve
Thabo Letsoalo -> owns -> Legacy-Automation -> RoleManagement.ReadWrite.Directory -> can assign Global Administrator
```

Every finding records **evidence**, **assumptions**, **what was not checked** and a **confidence** level, plus a suggested fix. Areas the free tier can't see (sign-in activity, Conditional Access) are reported as **coverage gaps**, not silently skipped.

### Graded against the answer key

`grade.py` compares the findings with `answer_key.json`: planted problems caught (P1–P8), legitimate setups wrongly flagged (N1–N4), and anything unexpected. The grader was also tested with deliberately broken findings to prove it reports misses and false alarms.

![Grade: perfect score](docs/images/08-engine-grade-perfect-score.png)

*Figure 8. `python grade.py` on the real tenant: 8/8 caught, 0/4 false alarms, 0 unexpected.*

![Risk report](docs/images/09-risk-report.png)

*Figure 9. `python report.py` turns the findings into a readable HTML report: severity counts, then one card per finding with evidence, assumptions, what wasn't checked, the access path and a suggested fix.*

## Technology stack

| Area | Used |
|---|---|
| Language | Python 3.11+ (uses the built-in `tomllib`; developed on Windows with PowerShell) |
| Identity platform | Microsoft Entra ID (Free tier), Microsoft Graph REST API v1.0 |
| Authentication | OAuth 2.0 client credentials through [MSAL for Python](https://github.com/AzureAD/microsoft-authentication-library-for-python) (`msal`) |
| HTTP | `requests` |
| Configuration | `python-dotenv` and a git-ignored `.env` |
| Repository security | Custom pre-commit secret scanner, GitHub Secret Protection with push protection |
| Storage | SQLite (Python standard library), provider-neutral schema ready for a future Okta collector |
| AI | Claude (Anthropic API in production; Claude Code CLI for testing, fully locked down), Ollama llama3.2:3b for offline comparison |

## Prerequisites

- A **test** Microsoft Entra ID tenant where you are Global Administrator. Never use an organisation's production tenant without written permission.
- Python 3.11 or later, and Git.
- Two app registrations in that tenant (below).

## Installation

```powershell
git clone https://github.com/AzaldoMAZ/least-privilege-copilot.git
cd least-privilege-copilot
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python tools/install_hook.py          # turns on the secret scanner for this clone
copy .env.example .env                # macOS/Linux: cp .env.example .env
```

Git hooks are not cloned, so `install_hook.py` has to be run once in every new clone.

## Configuration

### 1. Register the two apps

In the Entra admin center, go to **App registrations → New registration**. Choose single tenant and leave the redirect URI empty. Then, for each app:

1. **API permissions → Add a permission → Microsoft Graph → Application permissions.** Add the permissions from the table above.
2. Remove the default delegated `User.Read`. Neither app needs it.
3. Click **Grant admin consent** and check that every row shows *Granted*.
4. **Certificates & secrets → New client secret.** Copy the secret's **Value** (not the Secret ID). It's shown only once.

### 2. Fill in `.env`

| Variable | Where to find it |
|---|---|
| `TENANT_ID` | Entra ID → Overview → Tenant ID |
| `LAB_DOMAIN` | Entra ID → Overview → Primary domain (`yourtenant.onmicrosoft.com`) |
| `COLLECTOR_CLIENT_ID` / `COLLECTOR_CLIENT_SECRET` | The `lpc-collector` app's Overview page and its secret Value |
| `SEEDER_CLIENT_ID` / `SEEDER_CLIENT_SECRET` | The `lpc-seeder` app's Overview page and its secret Value |
| `DB_PATH` | Where `collect.py` writes the SQLite snapshot (default `data/tenant.db`, git-ignored) |
| `LAB_OWNER_OBJECT_IDS` | Object IDs (comma-separated) of approved Global Admin accounts such as the lab owner or break-glass. Kept out of Git; the engine reports them as Info instead of findings |

`.env` is git-ignored and listed in `.cursorignore`, so AI code editors can't read it either.

## Usage

The commands and results below were run against the lab tenant unless a step says otherwise.

```powershell
# 1. Prove each identity, using the permissions inside its token
python tools/check_auth.py collector
python tools/check_auth.py seeder

# 2. Dry run: reads the tenant and prints the plan. Writes nothing
python seed.py

# 3. Build the company (you must type APPLY to confirm)
python seed.py --apply

# 4. Independent read-only check as the collector
python tools/verify_seed.py

# 5. Roll back: dry run first, then delete (you must type DELETE to confirm)
python teardown.py
python teardown.py --apply

# 6. Check the planted problems are live (read-only)
python tools/verify_plant.py

# 7. Snapshot the whole tenant into SQLite, then look inside it (read-only)
python collect.py
python tools/inspect_db.py

# 8. Run the risk engine, grade it, and produce the readable report (offline, read-only)
python tools/show_access.py "Finance-Payments-Approve"   # direct vs effective members
python engine.py
python grade.py
python report.py                                       # writes exports/risk-report.html
```

Output markers used by `seed.py`: `+` created, `~` would be created (dry run), `=` already existed, `!` failed. The run ends with a totals line, for example:

```text
Done. created=226  would_create=0  already existed=0  failed=0
```

`seed.py` is safe to re-run. It checks for each object before creating it, so a second run only creates what's missing.

## Safety controls

| Control | Where it's used |
|---|---|
| Dry run by default | `seed.py` and `teardown.py`. Writes need `--apply` plus a typed confirmation (`APPLY` / `DELETE`) |
| Idempotency | Every create first checks for the object with `$filter` |
| Rollback manifest | `seed_manifest.json` records the ID of every created object. `teardown.py` deletes only those, in the order role assignments → groups → users |
| Re-check before delete | A user must still carry `companyName = TechsaConnect Lab (seeded)` and its original `mailNickname`, and a group its original name. Otherwise it's skipped and kept for review |
| Tenant guard | `teardown.py` refuses to run if the manifest's tenant doesn't match `.env` |
| Audit trail | Every action, skip and failure is appended to `logs/seed_log.jsonl` |
| Throwaway passwords | Seeded users get random 24-character passwords, are forced to change them, and the passwords are never printed or stored |
| Secrets out of Git | `.gitignore`, `.cursorignore`, a pre-commit scanner and GitHub push protection (Figure 7) |

![GitHub Secret Protection](docs/images/07-github-secret-protection.png)

*Figure 7. GitHub Secret Protection and push protection are enabled on this repository. This is the second layer behind the local pre-commit hook, which can be bypassed with `--no-verify`.*

`seed_manifest.json`, `logs/`, `data/` and `exports/` are git-ignored because they contain tenant object IDs.

## Testing and verification

| Test | Environment | Result |
|---|---|---|
| Both identities, token `roles` claim and `tid` | Real lab tenant | Collector holds 5 roles and seeder holds 4. Both match `.env`, `200 OK` |
| `seed.py` dry run | Real lab tenant | Run 5 times before applying: 226 planned actions each, 0 writes, 0 failures (confirmed from `logs/seed_log.jsonl`) |
| `seed.py --apply` | Real lab tenant | `created=226`, `failed=0` |
| `verify_seed.py` as the collector | Real lab tenant | 6/6 checks passed |
| Dry run, cancelled apply, apply, re-run, teardown dry run and apply, tamper test | In-memory fake Graph during development | 0 writes on dry run. Re-run created 0. Teardown deleted 76, left a pre-existing account untouched, and skipped a seeded user altered outside the tool |
| `scan_secrets.py` | Local | Blocks planted fake secrets. Known false positives (`os.getenv(...)`, example domains) fixed |
| `verify_plant.py` as the collector | Real lab tenant | 18/18 checks passed (all 8 planted problems live, all 4 legitimate items intact) |
| `collect.py` + `inspect_db.py` | Fake Graph, then real lab tenant | Snapshot of 507 rows. Counts reconcile with the seed plus the planted changes (61 users, 15 groups, 95 direct memberships, 7 role assignments, 11 app permissions). Credential hints confirmed not stored |

| `show_access.py` | Fake snapshot (incl. two groups containing each other), then real tenant | Fatima found as a NESTED approver with her full path. Loop handled without hanging |
| `engine.py` | Fake lab snapshot, then real tenant (snapshot #4) | 12 findings: 3 Critical, 5 High, 2 Medium, 2 Info. Identical on both |
| `grade.py` | Real findings, plus deliberately tampered findings | Real: 8/8 caught, 0/4 false alarms, 0 unexpected. Tampered: correctly reported 7/8 and 1 false alarm |

**Not tested yet:** `teardown.py` has not been run against the real tenant. The fake-Graph test harness isn't part of the repository yet, and there's no automated test suite or CI.

The full step-by-step record for Phase 1, including the failures along the way, is in [`docs/phase-1/README.md`](docs/phase-1/README.md).

## Project structure

```
.
├── lpc/
│   ├── graph.py            # shared Microsoft Graph client (auth, retries, paging)
│   ├── db.py               # provider-neutral SQLite snapshot schema
│   ├── access.py           # effective access: nested groups with paths
│   ├── rules.py            # the six detectors (R1–R6)
│   └── llm.py              # model providers (Ollama, Anthropic API, Claude Code) behind one interface
├── seeding/
│   └── company.py          # the fictional company design, data only
├── seed.py                 # builds the lab company (dry run by default)
├── teardown.py             # manifest-based rollback
├── collect.py              # read-only tenant snapshot → SQLite
├── engine.py               # risk engine: six detectors → data/findings.json
├── grade.py                # scores the findings against answer_key.json
├── report.py               # readable HTML report → exports/risk-report.html
├── explain.py              # Phase 3: AI explains each finding (rules pick the fix) → data/proposals.json
├── approve.py              # Phase 3: human approval queue, 10-day exceptions → data/decisions.json
├── execute.py              # Phase 3: applies APPROVED fixes as lpc-executor, verifies as the collector
├── policy.toml             # the rules the engine checks against
├── answer_key.md / .json   # planted problems: the engine's grading sheet
├── tools/
│   ├── check_auth.py       # proves an app identity from its token
│   ├── verify_seed.py      # read-only verification as the collector
│   ├── verify_plant.py     # read-only check of the planted problems
│   ├── inspect_db.py       # view the latest snapshot
│   ├── show_access.py      # direct vs effective members of a group
│   ├── scan_secrets.py     # pre-commit secret scanner
│   └── install_hook.py     # installs the scanner as a git hook
├── docs/
│   ├── images/             # screenshots and diagram used in this README
│   ├── phase-1/            # Phase 1 write-up and full redacted evidence
│   ├── phase-2/            # Phase 2 write-up (risk engine)
│   └── phase-3/            # Phase 3 write-up (Copilot, approval, executor)
├── data/                   # local tenant snapshot (git-ignored)
├── .env.example            # configuration template, placeholders only
├── .cursorignore           # keeps secrets and tenant data away from AI editors
└── requirements.txt
```

## Limitations

- **The executor applies two fix types so far** (`remove_app_owner`, `disable_user`). Fixes that need a judgement (which side of an SoD pair, which narrower app permission) are done by hand from the approved proposal.
- **With Claude, finding text (names and evidence) leaves the laptop.** Object IDs and secrets never do. `provider = "ollama"` keeps everything local.
- **The engine knows only what the policy tells it.** Role-vs-job checks rely on accurate job titles and an up-to-date `policy.toml`.
- **Graded against a small, known answer key** (8 planted problems in a 60-person lab). That proves the rules work, not that they cover every real-world risk.
- **The collector stores direct memberships only.** Effective (nested) membership is deliberately left for the engine to compute. Delegated permission grants (`oauth2PermissionGrants`) and sign-in data aren't collected yet.
- **Sign-in activity needs a premium licence.** On Entra ID Free, `signInActivity` returns `403 Authentication_RequestFromNonPremiumTenantOrB2CTenant`, so dormant-account detection will need another data source or a trial licence. This will be decided at the start of Phase 2.
- **Role-assignable groups need Entra ID P1,** so the lab assigns admin roles to individual users instead of groups.
- The apps authenticate with client secrets, not certificates.
- Built for a lab tenant with fictional people. It isn't hardened for production tenants.

## Roadmap

| Phase | Focus | Status |
|---|---|---|
| 1 | Real identity data: lab tenant, app identities, seeding, verification, then planted misconfigurations with an answer key and `collect.py` (Graph → SQLite) | **Complete** |
| 2 | Risk detection engine (deterministic, no AI): effective access, six detectors, findings with assumptions, grading, report | **Complete** (8/8, 0 false alarms) |
| 3 | Copilot: AI explanations, human approval queue, safe executor | **Complete** (10/10 fixes, 0 wrong concerns, first fix applied and verified) |
| 4 | Attack the Copilot (prompt injection), audit, before/after report | Planned |

## License

[MIT](LICENSE) © 2026 Azaldo Mazibuko
