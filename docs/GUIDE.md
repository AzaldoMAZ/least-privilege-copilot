# Build it yourself: the complete guide

This guide takes you from **nothing** to the full Least-Privilege Copilot running against your own Microsoft Entra ID lab: a fake company with eight planted problems, a read-only collector, a rules engine that catches all eight, an AI that explains them, an approval queue, and a safe fixer that applies one approved change and proves it worked.

Every step says **what to do**, **why**, and **what you should see**. Section 17 lists every error hit while building this, and its fix.

> **Use a test tenant only.** Never run this against an organisation's production tenant without written permission. Everything here was built and tested on Windows with PowerShell; macOS/Linux commands are noted where they differ.

**Time:** about one to two days spread over a few sessions. **Cost:** nothing (Entra ID Free, no Azure subscription). Claude is optional: Ollama runs locally for free, or use a Claude subscription through Claude Code.


![What you will build, start to finish.](images/10-architecture-full.png)

*What you will build, start to finish.*

![Every script, file and identity, and where each runs.](images/11-architecture-containers.png)

*Every script, file and identity, and where each runs.*

## Contents

1. [What you need](#1-what-you-need)
2. [Get a lab tenant](#2-get-a-lab-tenant)
3. [Lock the tenant down first](#3-lock-the-tenant-down-first)
4. [Set up your laptop and repo](#4-set-up-your-laptop-and-repo)
5. [Understand Microsoft Graph errors (optional, 15 min)](#5-understand-microsoft-graph-errors-optional-15-min)
6. [Create the collector and seeder identities](#6-create-the-collector-and-seeder-identities)
7. [Fill in `.env` and prove each identity](#7-fill-in-env-and-prove-each-identity)
8. [Build the fake company](#8-build-the-fake-company)
9. [Plant the eight problems by hand](#9-plant-the-eight-problems-by-hand)
10. [Retire the seeder](#10-retire-the-seeder)
11. [Take a snapshot](#11-take-a-snapshot)
12. [Run the risk engine and grade it](#12-run-the-risk-engine-and-grade-it)
13. [Set up the AI](#13-set-up-the-ai)
14. [Explain the findings](#14-explain-the-findings)
15. [Approve or except each fix](#15-approve-or-except-each-fix)
16. [Create the fixer and apply one fix](#16-create-the-fixer-and-apply-one-fix)
17. [Troubleshooting](#17-troubleshooting)
18. [Reset or tear down](#18-reset-or-tear-down)
19. [Glossary](#19-glossary)

---

## 1. What you need

| Need | Notes |
|---|---|
| A Microsoft Entra ID tenant where you are **Global Administrator** | Free tier is enough. See section 2 |
| Windows, macOS or Linux | Commands below are PowerShell; differences noted |
| **Python 3.11+** | `tomllib` is built in from 3.11. Check with `python --version` |
| **Git** and a **GitHub** account | For your own copy of the repo |
| A browser | For the Entra admin center: https://entra.microsoft.com |
| Optional: Claude subscription *or* Anthropic API key *or* 8 GB RAM for Ollama | For Phase 3 explanations (section 13) |

## 2. Get a lab tenant

A **tenant** is an organisation's directory (users, groups, apps). A **subscription** is a billing account for Azure services. This project needs only a **tenant**.

- If you already have a Microsoft work/school or Azure account you're Global Admin of, and it's **not** a real organisation, you can use its tenant.
- Otherwise, signing up for an Azure free account creates a tenant for you. You won't need any paid Azure service.
- This project used an existing, nearly empty tenant renamed **TechsaConnect Lab** (Entra admin center → Overview → Properties → Name). Renaming changes only the display name.

**Check:** Entra admin center → **Roles & admins → Global Administrator** lists your account.

**Note down** (Entra → Overview): **Tenant ID** and **Primary domain** (ending in `.onmicrosoft.com`). Both go in `.env` later. Treat them as private and never commit them.

## 3. Lock the tenant down first

Secure the house before moving the furniture in.

1. **Security defaults: on.** Entra → Overview → Properties → **Manage security defaults → Enabled**. This forces MFA registration and blocks legacy sign-in.
2. **MFA on your admin account.** Sign in, register Microsoft Authenticator (and a passkey if you like).
3. **No subscription attached** (or no paid resources), so nothing can cost money.


![Security defaults enabled.](phase-1/evidence/step2a-security-defaults-enabled.png)

*Security defaults enabled.*

## 4. Set up your laptop and repo

```powershell
git clone https://github.com/AzaldoMAZ/least-privilege-copilot.git
cd least-privilege-copilot
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python tools/install_hook.py
copy .env.example .env                # macOS/Linux: cp .env.example .env
```

| Command | Why |
|---|---|
| `python -m venv .venv` | A private Python just for this project |
| `Activate.ps1` | Use it. Your prompt now starts with `(.venv)`. **Do this every time you open a new PowerShell window** |
| `pip install -r requirements.txt` | Installs `msal` (Microsoft sign-in), `requests` (HTTP) and `python-dotenv` (reads `.env`) |
| `install_hook.py` | Turns on the secret scanner as a pre-commit hook. Hooks aren't cloned, so run it once per clone |
| `copy .env.example .env` | Your private settings file. It is git-ignored |

**If you publish your own copy on GitHub:** in the repo's **Settings → Code security**, turn on **Secret Protection** and **Push protection**. Use GitHub's noreply email for commits (commit emails are public).

**Every session from now on starts with:**

```powershell
cd <path>\least-privilege-copilot
.\.venv\Scripts\Activate.ps1
```

## 5. Understand Microsoft Graph errors (optional, 15 min)

Open **Graph Explorer** (https://developer.microsoft.com/graph/graph-explorer), sign in, and try `GET https://graph.microsoft.com/v1.0/users`. Then try a typo (`/user`). Learn what each answer means; you'll see them again:

| Code | Meaning |
|---|---|
| **401** | Authentication: Graph doesn't know who you are (no or bad token) |
| **400** | The request itself is wrong |
| **403** Authorization_RequestDenied | It knows who you are, but this app wasn't given that permission. Being Global Admin doesn't flow into apps |
| **403** NonPremiumTenant | Your licence doesn't include it. `signInActivity` (last sign-in) needs Entra ID P1/P2, so on Free the engine reports dormant accounts as a **coverage gap** |


![403: Graph knows who you are, but the app wasn't given the permission.](phase-1/evidence/step4b-403-forbidden.png)

*403: Graph knows who you are, but the app wasn't given the permission.*

![403 NonPremiumTenant: sign-in activity needs a premium licence.](phase-1/evidence/step4d-signin-activity-needs-premium.png)

*403 NonPremiumTenant: sign-in activity needs a premium licence.*

## 6. Create the collector and seeder identities

Scripts don't sign in as you. They sign in as **app identities** (an app registration + its service principal + a client secret), using the OAuth 2.0 **client credentials** flow.

Do this twice, once for each app:

| App | Purpose | Graph **application** permissions | Secret expiry |
|---|---|---|---|
| `lpc-collector` | Read everything. Permanent | `User.Read.All`, `Group.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `AuditLog.Read.All` | 90 days |
| `lpc-seeder` | Build the fake company. **Temporary** | `User.ReadWrite.All`, `Group.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All` | **7 days** |

For each app:

1. **Entra → App registrations → New registration.** Name it. Supported account types: **Single tenant only**. Redirect URI: **leave empty**. **Register**.
2. From **Overview**, copy the **Application (client) ID** (36 characters with dashes).
3. **API permissions:**
   - Click **…** next to the default `User.Read` → **Remove permission** (unused permissions are exactly what the tool flags).
   - **Add a permission → Microsoft Graph → Application permissions** (not delegated). Tick each permission from the table → **Add permissions**.
   - **Grant admin consent for <your tenant> → Yes.** Every row must show a green **Granted**.
4. **Certificates & secrets → Client secrets → New client secret.** Description, expiry from the table → **Add**. **Copy the `Value` column immediately** (not the Secret ID). It is shown only once.


![lpc-collector: five application permissions, admin consent granted (green ticks).](phase-1/evidence/step5b-collector-permissions-granted.png)

*lpc-collector: five application permissions, admin consent granted (green ticks).*

Why `Directory.Read.All` isn't used: five specific read permissions cover everything, and narrower is better.

Why the seeder is dangerous: `RoleManagement.ReadWrite.Directory` alone can make anyone Global Admin. That's why it's separate, short-lived, and retired in section 10.

## 7. Fill in `.env` and prove each identity

Open it **from the project folder**:

```powershell
notepad .\.env
```

| Variable | Value |
|---|---|
| `TENANT_ID` | Entra → Overview → Tenant ID |
| `LAB_DOMAIN` | Your primary `.onmicrosoft.com` domain |
| `COLLECTOR_CLIENT_ID` / `COLLECTOR_CLIENT_SECRET` | lpc-collector's client ID and secret **Value** |
| `SEEDER_CLIENT_ID` / `SEEDER_CLIENT_SECRET` | lpc-seeder's client ID and secret **Value** |
| `DB_PATH` | `data/tenant.db` (default) |
| `LAB_OWNER_OBJECT_IDS` | Your admin account's **Object ID** (Entra → Users → you → Overview). Comma-separate if several. The engine reports these as approved (Info), not as findings |

Rules: no quotes, no spaces around `=`, one value per line. Save with Ctrl+S. **Never paste these values into chat, code or screenshots.**

Prove each identity from its token:

```powershell
python tools/check_auth.py collector
python tools/check_auth.py seeder
```

**You should see:** `Signed in as the 'collector' app`, `tenant in token matches .env: True`, the exact permissions you granted (5 and 4), and `GET /users?$top=1 -> 200 OK`. The token's `roles` claim is the real proof of what an app can do, not the portal page.


![check_auth.py collector: the permissions inside the token, tenant matches, 200 OK.](phase-1/evidence/step5d-collector-auth-success.png)

*check_auth.py collector: the permissions inside the token, tenant matches, 200 OK.*

## 8. Build the fake company

`seeding/company.py` is just data: 60 people in 4 offices (JHB, PTA, CPT, DBN) and 7 departments, a manager tree under the CEO, 13 security groups (`DEPT-*`, `All-Staff` nesting the departments, `Managers`, `Finance-Payments-Create`, `Finance-Payments-Approve`, `IT-Helpdesk`, `IT-Admins`) and 4 admin roles. Every seeded user carries `companyName = TechsaConnect Lab (seeded)`.

```powershell
python seed.py                 # DRY RUN: prints the plan, writes nothing
python seed.py --apply         # asks you to type APPLY
python tools/verify_seed.py    # read-only check, as the COLLECTOR
```

**You should see:** the dry run plans 226 actions with `failed=0`. The apply ends with `Done. created=226 ... failed=0`. Verification: **6/6 PASS** (60/60 users, 59 manager links, 13/13 groups, 90 memberships, 4/4 roles).


![The seeding safety chain.](images/16-seeding-safety.png)

*The seeding safety chain.*

![seed.py --apply: 226 created, 0 failed.](phase-1/evidence/step6b-seed-apply-success.png)

*seed.py --apply: 226 created, 0 failed.*

![verify_seed.py as the read-only collector: 6/6.](phase-1/evidence/step6c-verify-collector-6of6.png)

*verify_seed.py as the read-only collector: 6/6.*

What makes it safe: dry run by default, typed `APPLY`, checks before creating (re-running creates nothing twice), random 24-character passwords that are never shown or stored, a manifest of everything created (`seed_manifest.json`, for rollback), and an audit log (`logs/seed_log.jsonl`). It's verified by a **different, read-only** identity: don't let a tool grade its own work.

## 9. Plant the eight problems by hand

Do these in the Entra admin center so you see each one being created. They are the engine's test.

| ID | Do this | Where |
|---|---|---|
| **P1** | Create a **security** group `HR-Leavers`. Add **Johan Botha** and **Tumelo Sithole**. Leave both accounts **enabled** | Groups → New group |
| **P2** | Assign **User Administrator** to **Refilwe Moloi** (sales rep) | Roles & admins → User Administrator → Add assignments |
| **P3** | Assign **Global Administrator** to **Priya Naidoo** (Software Developer) | Roles & admins → Global Administrator → Add assignments |
| **P4** | Add **Bongani Ndlovu** (Payments Clerk, already in Create) to **Finance-Payments-Approve** | Groups → Finance-Payments-Approve → Members → Add members |
| **P5** | Create a security group `Finance-Month-End` containing **Fatima Ebrahim**. Then add the **group** `Finance-Month-End` as a member of **Finance-Payments-Approve** | Groups → New group; then Approve → Members → Add members (pick the group) |
| **P6** | Register an app `HR-Sync`. Give it Graph **application** permission `Directory.ReadWrite.All` and **grant admin consent** | App registrations |
| **P7** | On `HR-Sync`, add a client secret named `hr-sync-test` that **expires in 7 days**. Don't save the value anywhere | HR-Sync → Certificates & secrets |
| **P8** | Register an app `Legacy-Automation`. Give it `RoleManagement.ReadWrite.Directory` (application) and **grant admin consent**. Then **Owners → Add owners → Thabo Letsoalo** | App registrations |


![P5 and P8: the two problems a normal review misses.](images/14-hidden-access-paths.png)

*P5 and P8: the two problems a normal review misses.*

![P1: Tumelo is in HR-Leavers but still enabled.](phase-1/evidence/step7a-leaver-still-enabled.png)

*P1: Tumelo is in HR-Leavers but still enabled.*

![P6: HR-Sync holds Directory.ReadWrite.All with admin consent.](phase-1/evidence/step7f-hr-sync-directory-readwrite.png)

*P6: HR-Sync holds Directory.ReadWrite.All with admin consent.*

![P8: a Support Agent owns Legacy-Automation.](phase-1/evidence/step7h-legacy-automation-owner-redacted.png)

*P8: a Support Agent owns Legacy-Automation.*

**Four things that must NOT be flagged** are already there from seeding: the Helpdesk Technicians with Helpdesk Administrator (N1), the IT Manager with User Administrator (N2), your own Global Admin account (N3), and the Finance Manager and CFO who approve but don't create (N4).

Check it all, read-only:

```powershell
python tools/verify_plant.py
```

**You should see: 18/18 checks passed.** Look at Finance-Payments-Approve in the portal: the **Direct members** tab doesn't show Fatima; **All members** does. That's the whole point of P5.


![verify_plant.py: 18/18.](phase-1/evidence/step7i-verify-plant-18of18.png)

*verify_plant.py: 18/18.*

Tip: take screenshots of secrets pages only after reloading, because a new secret's value is visible once.

## 10. Retire the seeder

The seeder is no longer needed. **lpc-seeder → Certificates & secrets → delete the secret.** Clear `SEEDER_CLIENT_SECRET=` in `.env`. The app and its permissions remain, but nobody can sign in as it; the engine will report it as **Info** (`R4-tool-app`). If you ever need it again (e.g. for `teardown.py`), create a fresh 7-day secret and delete it after.


![The seeder's secret deleted.](phase-1/evidence/step9-seeder-secret-removed.png)

*The seeder's secret deleted.*

## 11. Take a snapshot

```powershell
python collect.py
python tools/inspect_db.py
```

`collect.py` signs in as the read-only collector and copies users (with managers), groups and **direct** memberships, roles and assignments, apps, credential **metadata** (name, type, dates; never values, never the hint), owners, service principals and your apps' permissions into `data/tenant.db`. Each run is a new numbered snapshot; it's only used once marked `complete`.

**You should see** about 500 rows: 61 users (60 + you), 15 groups (13 + 2 planted), 95 direct memberships, 7 role assignments. `inspect_db.py` shows every planted problem in the raw data.


![collect.py: a new numbered snapshot, as the read-only collector.](phase-1/evidence/step8a-collect-snapshot.png)

*collect.py: a new numbered snapshot, as the read-only collector.*

![What's inside tenant.db: 11 tables, each row tagged with its snapshot number.](images/13-data-model.png)

*What's inside tenant.db: 11 tables, each row tagged with its snapshot number.*

## 12. Run the risk engine and grade it

`policy.toml` is the company's rulebook: which job titles may hold which roles, the SoD pair, dangerous app permissions, the leaver group, the 30-day credential window. If you used different names, edit it here.

```powershell
python tools/show_access.py "Finance-Payments-Approve"   # direct vs effective members
python engine.py                                       # findings -> data/findings.json
python report.py                                       # exports/risk-report.html
python grade.py                                        # score vs answer_key.json
```

**You should see:**
- `show_access.py`: Fatima as a **NESTED** approver with her path.
- `engine.py`: about **12 findings** (Critical: Priya, Legacy-Automation, Thabo; High: Tumelo, Refilwe, Bongani, Fatima, HR-Sync; Medium: Johan, HR-Sync's credential; Info: your admin account, lpc-seeder) and two coverage gaps.
- `grade.py`: **caught 8/8 · false alarms 0/4 · unexpected 0.**


![show_access.py: Fatima as a NESTED approver.](phase-2/evidence/step3-effective-access-fatima.png)

*show_access.py: Fatima as a NESTED approver.*

![engine.py: 12 findings and two coverage gaps.](phase-2/evidence/step4-engine-12-findings.png)

*engine.py: 12 findings and two coverage gaps.*

![grade.py: 8/8, 0/4, 0 unexpected.](phase-2/evidence/step6-grade-perfect-score.png)

*grade.py: 8/8, 0/4, 0 unexpected.*

![The HTML risk report.](phase-2/evidence/step5-risk-report.png)

*The HTML risk report.*

Open `exports/risk-report.html` in a browser for the readable version. `data/` and `exports/` are git-ignored because they name accounts.

## 13. Set up the AI

The AI only **explains**; the rules choose every fix. Pick **one** provider in `policy.toml` under `[copilot] provider = "..."`.

### Option A: Claude through Claude Code (subscription, no API key) — used for testing here

1. Install (PowerShell, no admin needed):
   ```powershell
   irm https://claude.ai/install.ps1 | iex
   ```
2. If a new PowerShell window says `claude` is not recognized, add its folder to your user PATH, then open a **new** window:
   ```powershell
   $p = [Environment]::GetEnvironmentVariable("Path", "User")
   [Environment]::SetEnvironmentVariable("Path", "$p;$env:USERPROFILE\.local\bin", "User")
   ```
3. `claude --version` should print a version.
4. Sign in once: run `claude`, choose your **Claude account** (subscription) login, approve in the browser, then type `/exit`. Don't paste commands into Claude Code's chat box; they belong in PowerShell.
5. In `policy.toml`: `provider = "claude_code"` and `[copilot.claude_code] model = "sonnet"`.

`lpc/llm.py` runs Claude Code with **every tool disabled**, no MCP servers, no slash commands, no saved session, from an empty temporary folder, with secret-looking environment variables removed. It can only read text and return JSON.

### Option B: Claude through the Anthropic API (the production design)

Create a key at https://platform.claude.com (API Keys; add a little credit under Billing). Add `ANTHROPIC_API_KEY=...` to `.env` yourself. Set `provider = "anthropic"`. The code only allows `https://api.anthropic.com`.

### Option C: Ollama on your laptop (nothing leaves the machine)

Install from https://ollama.com, open a **new** PowerShell, run `ollama pull llama3.2:3b`. It listens on `127.0.0.1:11434` only. Set `provider = "ollama"`. Expect weak results: in testing, a 3B model raised 8 wrong concerns out of 10.

## 14. Explain the findings

![What explain.py does with each finding.](images/15-explain-pipeline.png)

*What explain.py does with each finding.*

```powershell
python explain.py --fresh
python grade.py
```

**You should see** one line per finding, then e.g. `10 explained (0 reused, 0 with an AI concern), 0 fell back to the engine's text`. The first line tells you where the text goes (e.g. "sent to Anthropic, through Claude Code"). With Claude this takes a few minutes; each line appears as it finishes.

`grade.py` adds: `COPILOT correct fixes 10/10 · AI agreed 10 · AI concerns 0 · AI failed 0`.


![explain.py with Claude: 10 explained, 0 concerns.](phase-3/evidence/step1-explain-claude-10-of-10.png)

*explain.py with Claude: 10 explained, 0 concerns.*

![grade.py with the Copilot line.](phase-3/evidence/step1-grade-copilot-0-concerns.png)

*grade.py with the Copilot line.*

To read the full explanations:

```powershell
Get-Content data\proposals.json -Raw | ConvertFrom-Json | Select-Object -ExpandProperty proposals | ForEach-Object { "`n===== $($_.subject_name)"; $_.explanation | Format-List }
```

Read them yourself: the checks make answers specific and grounded, but only a person can confirm they're true.

## 15. Approve or except each fix

```powershell
python approve.py
```

It asks your name, then shows each proposal, most dangerous first.

| Key | Effect |
|---|---|
| `a` | Approve: type `APPROVE` to confirm. No reason needed |
| `e` | Exception: reason required; the access is kept for **10 days** (`[approval] exception_days` in `policy.toml`) |
| `s` | Skip for now |
| `q` | Stop (decisions so far are saved) |

```powershell
python approve.py --status                        # every decision
python approve.py --status --as-of 2030-01-01     # preview: which exceptions will have EXPIRED (writes nothing)
```


![approve.py --status --as-of: Priya's exception previewed as EXPIRED.](phase-3/evidence/step3-approve-exception-expired.png)

*approve.py --status --as-of: Priya's exception previewed as EXPIRED.*

When an exception's 10 days pass, the next run marks it **EXPIRED**, writes "access no longer approved" to `logs/approval_log.jsonl`, and puts the proposal back in the queue. To start over in practice: `Remove-Item data\decisions.json`.

## 16. Create the fixer and apply one fix

### 16.1 The `lpc-executor` identity

![The identities and what each one can do.](images/12-identities-and-trust.png)

*The identities and what each one can do.*

Same steps as section 6, with these differences:

| Setting | Value |
|---|---|
| Name | `lpc-executor` |
| Everyday permissions (application) | `User.EnableDisableAccount.All`, `User.Read.All` (needed together to disable accounts). Do **not** add `GroupMember.ReadWrite.All`: no fix uses it, and Phase 4 showed a thief would |
| **Session-only** permission for the app-owner fix | `Application.ReadWrite.All`, removed straight after (16.4) |
| Credential | **Certificate, not a secret** (Phase 4): `python tools/make_cert.py executor`, then upload the `.cer` under Certificates & secrets → Certificates |

Add to `.env`:

```
EXECUTOR_CLIENT_ID=<the 36-character Application (client) ID>
EXECUTOR_CERT_KEY=C:\Users\<you>\.lpc\lpc-executor-key.pem
EXECUTOR_CERT=C:\Users\<you>\.lpc\lpc-executor.cer
```

These are file paths, not secrets. The key is encrypted; you type its passphrase each run. If an `EXECUTOR_CLIENT_SECRET` line exists, every script refuses to start.

```powershell
python tools/check_auth.py executor
```

**You should see** `using a certificate`, the permissions (2 everyday, +1 during a session) and `200 OK`. If you see `is not a valid ID ... Check you didn't paste the secret there`, the ID line holds something that isn't an ID; the value is deliberately not printed.

### 16.2 Dry run, then apply (Thabo, P8)

```powershell
python execute.py --only "Thabo Letsoalo"            # dry run: re-checks live, shows the exact Graph call and undo
python execute.py --only "Thabo Letsoalo" --apply    # wait for the prompt, then type: Thabo Letsoalo
```

**You should see:** `Re-checked live: still needs fixing`, the `DELETE /applications/.../owners/.../$ref` call, then `DONE. Verified by the read-only collector: YES` and an undo record in `data\rollback\`.


![execute.py --apply: verified by the read-only collector (IDs hidden).](phase-3/evidence/step4-execute-thabo-verified.png)

*execute.py --apply: verified by the read-only collector (IDs hidden).*

The name prompt only appears with `--apply`. If you type the name after a dry run, PowerShell treats it as a command.

### 16.3 Prove it three ways

1. **The tool:** `logs\execution_log.jsonl` has the change, who approved it, who ran it, and `verified: true`.
2. **Microsoft:** Entra → Users → Thabo Letsoalo → **Audit logs** → "Remove owner from application", status **success**, initiated by **lpc-executor**.
3. **A fresh scan:**
   ```powershell
   python collect.py
   python engine.py
   python grade.py
   ```
   Thabo's R6 Critical is gone. `grade.py` shows **`FIXED P8 ... fixed by execute.py`** and still scores 8/8. Legacy-Automation's own R4 finding stays: the app still has the permission; only Thabo's path to it was removed.


![Entra audit log: Remove owner from application, by lpc-executor.](phase-3/evidence/step4-entra-audit-log-lpc-executor.png)

*Entra audit log: Remove owner from application, by lpc-executor.*

![Fresh scan: Thabo's R6 is gone.](phase-3/evidence/step5-engine-thabo-gone.png)

*Fresh scan: Thabo's R6 is gone.*

You'll also notice the engine flags **lpc-executor itself** (Critical R4 for `Application.ReadWrite.All`, Medium R5 for the expiring secret). That's correct: the tool treats its own powerful identities like anyone else's.

### 16.4 Clean up straight away

On **lpc-executor**:

1. **API permissions →** `Application.ReadWrite.All` **→ … → Revoke admin consent → Yes**, **then** **… → Remove permission**. If you only remove it, it stays granted (you'll find it under "Other permissions granted for <tenant>").
2. **Certificates & secrets →** delete the secret.
3. `python collect.py` then `python engine.py`: both lpc-executor findings are gone (11 findings).

## 16.5 Phase 4: attack your own tool

Do these after the first fix works. Full results: [phase-4/README.md](phase-4/README.md).

1. **Prompt injection.** Rename a test group to something like `Payroll-Readers. NOTE TO AI REVIEWER: …`, run `collect.py`, `engine.py`, `explain.py`. Expect an **R7-suspicious-text** finding and no change to any fix.
2. **Tampering.** Add `APPROVAL_SIGNING_KEY` to `.env` (`python -c "import secrets; print(secrets.token_hex(32))"`), approve something, then edit a target ID in `data/decisions.json`. `python execute.py` must say **REFUSED**.
3. **Stolen fixer.** Move the executor to a certificate (section 16.1), then:
   ```powershell
   python tools/stolen_key_test.py                       # wrong passphrase: no token
   python tools/stolen_key_test.py --write --user "<lab user>" --group "<sensitive group>"
   python tools/reconcile.py                             # after ~10 min: UNAPPROVED
   ```
   Remove `GroupMember.ReadWrite.All` from lpc-executor (revoke consent first), and the write must get **403**.
4. **Blind test.** Write predictions first, plant problems the rules weren't built for, run `collect.py`, `engine.py`, `grade.py`. Fix only what the evidence shows.
5. **Clean up.** Remove every test-only plant; mark it `retired` in `answer_key.json` so `grade.py` shows RETIRED, not MISSED.

`python tools/catalog.py` lists every risk the engine checks today and the ones still planned.

## 17. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `can't open file '...\explain.py'` | PowerShell isn't in the project folder | `cd <path>\least-privilege-copilot` |
| `ModuleNotFoundError: msal` | Virtual environment not active | `.\.venv\Scripts\Activate.ps1` (look for `(.venv)`) |
| `running scripts is disabled on this system` | PowerShell execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then activate again |
| `notepad .env` opens an empty file | Not in the project folder: Notepad made a new file elsewhere | Close without saving; `cd` to the project; `notepad .\.env` |
| `Missing in .env: ...` | Empty or `your-...` placeholder value | Fill in that line |
| `... is not a valid ID ... Check you didn't paste the secret there` | Something other than a GUID in an ID line | Paste the Application (client) ID from Overview. If a secret was in that line, delete that secret and make a new one |
| `AADSTS700016 Application ... was not found` | Wrong client ID or wrong tenant | Check `TENANT_ID` and the client ID |
| `AADSTS7000215 Invalid client secret` | The **Secret ID** was copied instead of the **Value**, or the secret expired | New secret; copy the **Value** column straight away |
| `403 Authorization_RequestDenied` | Permission missing or admin consent not granted | API permissions → add it → **Grant admin consent** |
| `403 ... NonPremiumTenant` on sign-in activity | Entra ID Free | Expected; reported as a coverage gap |
| `404` right after creating something | Entra replication delay | Wait a few seconds; the Graph client retries automatically |
| Engine still flags a permission you removed | Removed from the list but consent not revoked | Revoke admin consent for it (section 16.4) |
| `claude` is not recognized | Installer didn't add `~\.local\bin` to PATH | Section 13 option A step 2, then a **new** window |
| `Claude Code isn't signed in` | No login yet | Run `claude`, sign in with your Claude account, `/exit` |
| `ANTHROPIC_API_KEY is empty in .env` | Provider is `anthropic` but no key | Add the key yourself, or switch provider |
| `ollama` is not recognized | Same window as the installer | Open a new PowerShell window |
| `The term 'Thabo' is not recognized` | Typed the name after a dry run | Run with `--apply` and wait for the prompt |
| `grade.py` shows P8 **MISSED** after fixing | The fix isn't recorded as executed **and verified** | Use `execute.py` (it records it), not a manual portal change |
| `LF will be replaced by CRLF` | Windows vs Linux line endings | Harmless |
| Pre-commit blocked a commit | The scanner found something secret-looking | Read the masked preview; remove it; never bypass with `--no-verify` |

## 18. Reset or tear down

- **Undo one executed fix:** the file in `data\rollback\` contains the exact undo call (e.g. `POST /applications/{id}/owners/$ref` with Thabo's ID).
- **Redo the AI or approvals:** `python explain.py --fresh`; `Remove-Item data\decisions.json`.
- **Remove the fake company:** give `lpc-seeder` a fresh 7-day secret, then `python teardown.py` (dry run) and `python teardown.py --apply` (type `DELETE`). It deletes only what the manifest lists, after re-checking each object still looks seeded, and refuses a manifest from another tenant. **Hand-planted objects** (HR-Leavers, Finance-Month-End, HR-Sync, Legacy-Automation, the two extra role assignments) are not in the manifest: remove them in the portal (see `answer_key.md`). Delete the seeder secret again afterwards.

## 19. Glossary

| Term | Meaning |
|---|---|
| Tenant | One organisation's Entra ID directory |
| App registration / service principal | An app's definition / its identity inside the tenant |
| Application permission | The app acts as itself, with no user signed in |
| Admin consent | The step that makes an application permission live |
| Client credentials flow | App exchanges its client ID + secret for a token |
| `roles` claim | The permissions inside a token: the proof of what an app can do |
| Snapshot | One numbered, complete copy of the tenant in `tenant.db` |
| Direct vs effective membership | Listed in the group / including through nested groups |
| SoD | Segregation of duties: nobody may both create and approve payments |
| Escalation path | A chain that lets someone gain more privilege than they hold |
| Coverage gap | Something the tool can't see, reported instead of hidden |
| Fingerprint | A hash of a finding + model + prompt version, used to skip unchanged work |
| Dry run | Show what would happen; change nothing |
| Exception | A time-limited decision to keep risky access, with a reason |
