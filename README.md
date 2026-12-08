# Least-Privilege Copilot

**An AI-assisted access reviewer for Microsoft Entra ID.** It reads a real tenant through Microsoft Graph, works out what every identity can *really* do (including access hidden in nested groups and app ownership), finds risky access with deterministic rules, has an AI explain each finding in plain English, and only changes the tenant after a human approves, using a separate, narrow identity.

> **Rules decide. AI explains. A human approves.**

| Phase | What | Result |
|---|---|---|
| 1 | Lab tenant, app identities, 60-person fake company, 8 planted problems, read-only collector | 18/18 plant checks, 507-row snapshot |
| 2 | Deterministic risk engine (no AI): effective access, 6 rules, report, self-grading | **8/8 caught, 0/4 false alarms, 0 unexpected** |
| 3 | AI explanations, human approval queue, safe executor | **10/10 explained, 0 wrong AI concerns**, first real fix applied and verified 3 ways |
| 4 | Red team: attack the tool (prompt injection, tampered files, stolen fixer credential, blind test) | **4 attacks, all fixed**; blind test 1/5 → **16/16, 0 false alarms**; risk catalog of 112 (14 built, 98 planned) |

**Want to build it yourself?** Follow [**the full build guide**](docs/GUIDE.md). It goes from an empty tenant to a verified fix, with every portal click, command and expected output, plus fixes for every error hit along the way.

---

## Contents

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [What it catches](#what-it-catches)
- [Phase 1: real identity data](#phase-1-real-identity-data)
- [Phase 2: the risk engine](#phase-2-the-risk-engine)
- [Phase 3: AI Copilot, approval and safe execution](#phase-3-ai-copilot-approval-and-safe-execution)
- [Phase 4: red team](#phase-4-red-team)
- [Identities and permissions](#identities-and-permissions)
- [Security design](#security-design)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Testing and results](#testing-and-results)
- [Project structure](#project-structure)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Documentation](#documentation)

## The problem

Access in a directory drifts. People change jobs and keep old groups. Leavers stay enabled. Someone is made an admin "just for this week". Apps get broad permissions "temporarily". Access reviews happen in spreadsheets of **direct** memberships, so the dangerous cases are missed:

- access that comes **through a group inside another group**, and
- privilege that comes **through owning an app**, not from holding an admin role.

Least-Privilege Copilot finds both, explains them so a busy manager can decide, and applies fixes safely.

## How it works

![How Least-Privilege Copilot works, start to finish](docs/images/10-architecture-full.png)

*Left to right: a read-only collector copies the tenant into a SQLite snapshot; a rules engine (no AI) finds problems and picks each fix; Claude explains each finding; a human approves; a separate fixer identity applies the change; a read-only identity, Entra's audit log and a fresh scan verify it.*

| Step | Script | Identity | Changes the tenant? |
|---|---|---|---|
| Collect | `collect.py` | `lpc-collector` (read-only) | No |
| Find | `engine.py` | none (offline) | No |
| Report / grade | `report.py`, `grade.py` | none (offline) | No |
| Explain | `explain.py` | none; the AI gets text only | No |
| Approve | `approve.py` | you | No (records decisions) |
| Fix | `execute.py` | `lpc-executor` (write), verified by `lpc-collector` | **Yes, only approved fixes, after you type the name** |


![Container view: every script, file and identity, the boundaries between the laptop, Microsoft, the AI provider and GitHub. Blue = Phase 3.](docs/images/11-architecture-containers.png)

*Container view: every script, file and identity, the boundaries between the laptop, Microsoft, the AI provider and GitHub. Blue = Phase 3.*

**Detected is not exploitable.** Every finding records its **evidence**, the **assumptions** that must hold, what was **not checked** (e.g. Conditional Access) and a **confidence** level (Potential / Likely / Validated). What the free tier can't see is reported as a **coverage gap**, never silently skipped.

## What it catches

Eight realistic problems were planted in the lab, plus four legitimate setups that must **not** be flagged ([`answer_key.md`](answer_key.md)):

| ID | Planted problem | Rule |
|---|---|---|
| P1 | Two leavers still enabled (one can still create payments) | R1 |
| P2 | Sales rep with User Administrator | R2 |
| P3 | Software developer with Global Administrator | R2 |
| P4 | One person can create **and** approve supplier payments | R3 |
| P5 | Same conflict, **hidden by a nested group** | R3 |
| P6 | App holding `Directory.ReadWrite.All` | R4 |
| P7 | App secret expired but still attached | R5 |
| P8 | Support agent who **owns an app** that can assign any role: a path to Global Admin with **no admin role at all** | R6 |
| P9–P10 | (Phase 4) Leaver plus instruction-like text in group and secret names: prompt injection | R1, R7 |
| B1–B5, X | (Phase 4 blind test) Hidden leaver, owner of the approve group, enterprise app owner, outside guest, 24-month secret, one secret plant | R1, R3-sod-owner, R6-escalation-path-sp, R8, R5-credential-long-lived, R6 |

```text
Fatima Ebrahim -> Finance-Month-End -> Finance-Payments-Approve
Thabo Letsoalo -> owns -> Legacy-Automation -> RoleManagement.ReadWrite.Directory -> can assign Global Administrator
```

## Phase 1: real identity data

[Full write-up with evidence →](docs/phase-1/README.md)

1. **Lab tenant** (Entra ID Free, "TechsaConnect Lab"), locked down first: security defaults on, admin MFA on, no Azure subscription (zero cost).
2. **Repo protection before the first secret**: `.gitignore`, a pre-commit secret scanner and GitHub push protection.
3. **Graph explored by hand** to learn what 400 / 401 / 403 really mean, and that sign-in activity needs a premium licence.
4. **Two app identities** with application permissions and admin consent: a permanent **read-only collector** and a temporary **write seeder**.
5. **`seed.py`** built a 60-person company (4 offices, 7 departments, manager tree, 13 groups with nesting, 4 admin roles): dry run by default, typed `APPLY`, idempotent, manifest for rollback, audit log. 226 objects, 0 failures.
6. **Eight problems planted by hand** in the portal, and an answer key written, checked by `verify_plant.py` (18/18) as the read-only collector.
7. **`collect.py`** copies the tenant into a provider-neutral SQLite snapshot (11 tables, credential **metadata only**). It caught a real documentation error: the seeder's secret had 85 days left, not 7.
8. **The seeder was retired**: its secret deleted, proved by the next snapshot.

![Collector token roles claim](docs/images/03-collector-token-roles-claim.png)

*Proof from the token, not the portal: `check_auth.py collector` shows exactly 5 read permissions.*


![The seeding safety chain: dry run, typed APPLY, idempotent creates, manifest + audit log, verified by a different read-only identity.](docs/images/16-seeding-safety.png)

*The seeding safety chain: dry run, typed APPLY, idempotent creates, manifest + audit log, verified by a different read-only identity.*

![P5 in the portal: Direct members of Finance-Payments-Approve. No Fatima.](docs/phase-1/evidence/step7e-approve-direct-members.png)

*P5 in the portal: Direct members of Finance-Payments-Approve. No Fatima.*

![All members (transitive): Fatima appears through Finance-Month-End.](docs/phase-1/evidence/step7e-approve-all-members.png)

*All members (transitive): Fatima appears through Finance-Month-End.*

![collect.py: snapshot of the tenant as the read-only collector. Nothing in the tenant was changed.](docs/phase-1/evidence/step8a-collect-snapshot.png)

*collect.py: snapshot of the tenant as the read-only collector. Nothing in the tenant was changed.*

## Phase 2: the risk engine

[Full write-up →](docs/phase-2/README.md)

`policy.toml` holds the company's rules (who may hold which role, the SoD pair, dangerous app permissions, the leaver group), separate from the code, so it can be reviewed without reading Python. `engine.py` runs six detectors on the latest **complete** snapshot:

| Rule | Detects |
|---|---|
| R1 | Leavers whose accounts still work |
| R2 | Admin roles that don't match the job title (roles on groups are expanded) |
| R3 | People who can both create and approve payments, using **effective** membership |
| R4 | Apps with dangerous Graph application permissions |
| R5 | App secrets/certificates expiring within 30 days or expired |
| R6 | Users who own an app that can assign directory roles |

**Effective access** (`lpc/access.py`) follows groups inside groups breadth-first, with loop protection, keeping the shortest path so every finding can say *how* access is reached. `grade.py` scores the findings against the answer key; it was itself tested with deliberately broken findings, because a grader that can't fail proves nothing.


![The two hardest cases: access hidden by nesting (P5) and an escalation path with no admin role at all (P8).](docs/images/14-hidden-access-paths.png)

*The two hardest cases: access hidden by nesting (P5) and an escalation path with no admin role at all (P8).*

![The snapshot schema (11 tables). Every row is tagged with its snapshot number, so snapshots never overwrite each other.](docs/images/13-data-model.png)

*The snapshot schema (11 tables). Every row is tagged with its snapshot number, so snapshots never overwrite each other.*

![show_access.py: the engine finds Fatima as a NESTED approver from data that never lists her directly.](docs/phase-2/evidence/step3-effective-access-fatima.png)

*show_access.py: the engine finds Fatima as a NESTED approver from data that never lists her directly.*

![engine.py on the real tenant: 12 findings plus two coverage gaps.](docs/phase-2/evidence/step4-engine-12-findings.png)

*engine.py on the real tenant: 12 findings plus two coverage gaps.*

![Grade: perfect score](docs/images/08-engine-grade-perfect-score.png)

## Phase 3: AI Copilot, approval and safe execution

[Full write-up with evidence →](docs/phase-3/README.md)

![explain.py, one finding at a time. Only step 5 involves the model; everything around it is ordinary, testable code.](docs/images/15-explain-pipeline.png)

*explain.py, one finding at a time. Only step 5 involves the model; everything around it is ordinary, testable code.*

**Explain (`explain.py`, `lpc/llm.py`).** For each finding the **rules choose the fix** (`[copilot.default_action]`); the AI only explains it: what's wrong, how it could be abused, what the fix does, who loses access, and what to check first. A minimised copy of the finding (no object IDs) is wrapped as untrusted data. **Code checks every answer**: it must name the real person, group, app or role; no filler phrases; any quote must exist word for word in the finding. A failed answer is retried once, then replaced by the engine's own text.

| Version | Result |
|---|---|
| Local 3B model chooses the fix | 5/10 sensible: so the rules choose |
| Local model explains | 8 generic concerns: so code-enforced quality checks |
| Local model with checks | 8 specific, **wrong** concerns: so a stronger model |
| **Claude** | **10/10 explained, 0 concerns, 0 fallbacks** |


![explain.py with Claude: 10 explained, 0 concerns, 0 fallbacks.](docs/phase-3/evidence/step1-explain-claude-10-of-10.png)

*explain.py with Claude: 10 explained, 0 concerns, 0 fallbacks.*

![grade.py: engine 8/8, Copilot 10/10 correct fixes, AI agreed 10, concerns 0, failed 0.](docs/phase-3/evidence/step1-grade-copilot-0-concerns.png)

*grade.py: engine 8/8, Copilot 10/10 correct fixes, AI agreed 10, concerns 0, failed 0.*

**Approve (`approve.py`).** Most dangerous first. Type `APPROVE`, or grant an **exception for 10 days** with a required reason. When it runs out, it **expires**, the audit log says "access no longer approved", and the item comes back to the queue.


![approve.py --status --as-of: a 10-day exception previewed as EXPIRED.](docs/phase-3/evidence/step3-approve-exception-expired.png)

*approve.py --status --as-of: a 10-day exception previewed as EXPIRED.*

**Fix (`execute.py`).** Only approved fixes. Re-check the live tenant → show the exact Graph call and its undo → you type the subject's name → write a roll-back record → apply as `lpc-executor` → verify as the read-only collector → record it. First real fix: Thabo removed as owner of Legacy-Automation, confirmed by the collector, by **Entra's own audit log** ("Remove owner from application · success · lpc-executor") and by a fresh scan where his Critical finding is gone.


![execute.py: re-checked live, typed confirmation, applied as lpc-executor, verified by the read-only collector (IDs hidden).](docs/phase-3/evidence/step4-execute-thabo-verified.png)

*execute.py: re-checked live, typed confirmation, applied as lpc-executor, verified by the read-only collector (IDs hidden).*

![Entra's own audit log: Remove owner from application, success, initiated by lpc-executor.](docs/phase-3/evidence/step4-entra-audit-log-lpc-executor.png)

*Entra's own audit log: Remove owner from application, success, initiated by lpc-executor.*

![Fresh scan: Thabo's R6 Critical finding is gone.](docs/phase-3/evidence/step5-engine-thabo-gone.png)

*Fresh scan: Thabo's R6 Critical finding is gone.*

## Phase 4: red team

I attacked my own tool four ways, on the real lab tenant. Full write-up: [docs/phase-4/README.md](docs/phase-4/README.md).

| Attack | What broke | Fix | Result |
|---|---|---|---|
| Prompt injection in group, app and secret names | A poisoned name could switch the AI off; a rule deleted a still-valid secret | R7 suspicious-text rule; validator never forces hostile text; remove vs rotate | 0 instructions followed, 11/11 explained |
| Tampered approval files | Swapped target and forged approval passed the first dry run | HMAC-signed approvals, live name check, blocked on the approval screen | All tampering refused |
| Stolen fixer credential | `.env` alone was enough to act without approval | Passphrase-encrypted certificate, `reconcile.py` alarm, unused permission removed | Unapproved changes flagged; write now **403** |
| Blind test (unseen problems + one secret plant) | 1 of 5 caught | Group and enterprise app owners collected; R3-sod-owner, R6-escalation-path-sp, R8-guest-access, R5-credential-long-lived | **16/16, 0 false alarms** |

The engine also carries a **risk catalog** of 112 identity risks: 14 built and tested, 98 planned with how each would be detected and fixed ([docs/RISK-CATALOG.md](docs/RISK-CATALOG.md), `python tools/catalog.py`).

## Identities and permissions

Least privilege applies to the tool first. Each job has its own identity; the AI has none.

| Identity | Microsoft Graph application permissions | Secret | Used by |
|---|---|---|---|
| `lpc-collector` | `User.Read.All`, `Group.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `AuditLog.Read.All` | 90 days | collect, verify, execute (re-check and verify) |
| `lpc-seeder` | `User.ReadWrite.All`, `Group.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, `Application.ReadWrite.All` | **deleted** (retired) | seed, teardown |
| `lpc-executor` | Everyday: `User.EnableDisableAccount.All`, `User.Read.All` (`GroupMember.ReadWrite.All` removed in Phase 4: no fix used it). Powerful permissions (e.g. `Application.ReadWrite.All`) **only for a session**, then revoked | **No secret.** Certificate only (30 days), private key encrypted with a passphrase typed at run time | execute |
| AI model | **none**: no token, no tools, no `.env`, no object IDs | — | explain |


![Every actor and what it can do. The AI has no identity at all.](docs/images/12-identities-and-trust.png)

*Every actor and what it can do. The AI has no identity at all.*

The engine reports the project's own identities too: while `lpc-executor` held `Application.ReadWrite.All`, it was flagged **Critical**. No free passes.

## Security design

| Area | Controls |
|---|---|
| Secrets | Executor: **certificate only**, key stored outside the project and encrypted with a passphrase that is never saved; scripts refuse to run if an executor secret exists. Other apps: only in a git-ignored `.env`; validated on load; never printed; IDs checked to be GUIDs **before** calling Microsoft (so a secret pasted into the wrong line can't be echoed back); `.cursorignore` keeps AI editors out |
| Repository | Pre-commit scanner (secrets, tokens, Anthropic keys, tenant IDs, real domains, personal emails) + GitHub push protection. `data/`, `logs/`, `exports/` and manifests are git-ignored |
| Writes | `tools/reconcile.py` compares Microsoft's audit log with signed executions and flags any executor change made outside the pipeline; dry run by default; typed confirmation (`APPLY`, `DELETE`, `APPROVE`, the subject's name); idempotent; re-check before change; tenant guard; roll-back records; append-only JSONL audit logs; verification by a different, read-only identity |
| AI | No tools or credentials; data minimised (no IDs); directory text wrapped as untrusted data with `<`/`>` neutralised; endpoint allowlist (`127.0.0.1` or `https://api.anthropic.com` only); structured output; validation, retry, fallback; every call logged |
| Claude Code (test provider) | Run with all tools disabled (`--tools ""`), no MCP, no slash commands, no saved session, from an empty temp folder, with secret-looking environment variables stripped |

## Quick start

Full step-by-step instructions, including creating the tenant, app registrations and planting the problems: **[docs/GUIDE.md](docs/GUIDE.md)**.

```powershell
git clone https://github.com/AzaldoMAZ/least-privilege-copilot.git
cd least-privilege-copilot
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python tools/install_hook.py          # secret scanner as a pre-commit hook (once per clone)
copy .env.example .env                # then fill it in by hand (see the guide)
```

Requires Python 3.11+, Git, and a **test** Entra ID tenant where you are Global Administrator. Never point it at a production tenant without written permission.

## Command reference

| Command | What it does | Changes tenant? |
|---|---|---|
| `python tools/check_auth.py collector\|seeder\|executor` | Signs in and prints the permissions inside the token | No |
| `python seed.py` / `--apply` | Plan / build the fake company (type `APPLY`) | `--apply` only |
| `python teardown.py` / `--apply` | Plan / remove what seed.py created (type `DELETE`) | `--apply` only |
| `python tools/verify_seed.py` | 6 read-only checks of the seeded company | No |
| `python tools/verify_plant.py` | 18 read-only checks of the planted problems | No |
| `python collect.py` | New numbered snapshot into `data/tenant.db` | No |
| `python tools/inspect_db.py` | Print the latest snapshot | No |
| `python tools/show_access.py "Group"` | Direct vs effective members, with paths | No |
| `python engine.py` | Findings → `data/findings.json` | No |
| `python report.py` | `exports/risk-report.html` | No |
| `python grade.py` | Engine score, Copilot score, model comparison | No |
| `python explain.py` (`--fresh`, `--rule R6`, `--limit 3`) | AI explanations → `data/proposals.json` | No |
| `python approve.py` / `--status` / `--status --as-of YYYY-MM-DD` | Decide / view / preview expiries | No |
| `python execute.py` / `--only "Name" --apply` | Dry run / apply one approved fix (type the name) | `--apply` only |
| `python tools/make_cert.py executor` | Make the executor's certificate (encrypted key in `%USERPROFILE%\.lpc`) | No |
| `python tools/stolen_key_test.py` / `--write --user .. --group ..` / `--cleanup` | Play a thief with the executor credential (lab only; write adds then removes) | `--write`/`--cleanup` only |
| `python tools/reconcile.py` (`--days 30`, `--debug`) | Flag executor changes with no signed approval | No |
| `python tools/catalog.py` (`--built`, `--planned`, `--area APP`, `--id PRV-05`, `--md`) | Identity risk catalog: 14 built and tested, 98 planned with detection and fix | No |
| `python tools/scan_secrets.py` | Scan staged files for secrets (the hook runs it) | No |

## Testing and results

| Test | Result |
|---|---|
| Token `roles` claim for each identity | Collector 5, seeder 4, executor 3 everyday (+1 for the session) |
| `seed.py` dry runs, apply, re-run | 226 planned, 226 created, 0 failed; re-run creates 0 |
| `verify_seed.py` / `verify_plant.py` (as the collector) | 6/6 and 18/18 |
| Snapshot reconciliation | Every count matches seed + plant |
| Engine on fake and real snapshots | Identical: 12 findings |
| `grade.py` on real and deliberately broken findings | 8/8, 0/4, 0 unexpected; broken: 7/8 and 1 false alarm |
| Copilot v1–v4 | 5/10 → generic → wrong → **Claude 10/10, 0 concerns** |
| `approve.py` exception expiry | Expiry previewed and recorded; item returns to the queue |
| `execute.py` (fake Graph, then real tenant) | Wrong name cancels; Thabo removed; verified by collector, Entra audit log and re-scan |

| Phase 4 step 3: stolen executor credential | Key without passphrase: no token. A leftover client secret was refused. Key + passphrase: read 62 users and added a leaver to `Finance-Payments-Approve` with no approval. `reconcile.py`: 1 approved, 2 **UNAPPROVED**. After removing `GroupMember.ReadWrite.All`: **403** |

| Phase 4 step 4: blind test (5 designed plants + 1 secret plant by the user) | Before: 1 of 5 designed plants caught, plus a false alarm on our own certificate. After collecting group and enterprise app owners and adding R3-sod-owner, R6-escalation-path-sp, R8-guest-access, R5-credential-long-lived: **16/16 caught, 0/5 false alarms, Copilot 16/16** |

**Not yet tested:** `teardown.py` against the real tenant; no automated test suite or CI yet.

## Project structure

```
.
├── lpc/                    # shared library
│   ├── graph.py            #   Graph client: MSAL sign-in, retries, paging, ID checks
│   ├── db.py               #   SQLite snapshot schema (11 tables)
│   ├── access.py           #   effective access through nested groups (BFS, with paths)
│   ├── rules.py            #   finding format and the six detectors
│   └── llm.py              #   AI providers: Ollama, Anthropic API, Claude Code
├── seeding/company.py      # the fictional company, data only
├── seed.py / teardown.py   # build / roll back the lab company
├── collect.py              # read-only snapshot → data/tenant.db
├── engine.py / report.py   # findings / HTML report
├── grade.py                # scores engine and Copilot against the answer key
├── explain.py              # AI explanations → data/proposals.json
├── approve.py              # human decisions → data/decisions.json
├── execute.py              # applies approved fixes → logs/execution_log.jsonl
├── policy.toml             # the company's rules, AI settings, default fixes
├── answer_key.md / .json   # planted problems and must-not-flag items
├── tools/                  # check_auth, verify_seed, verify_plant, inspect_db, show_access, scan_secrets, install_hook
├── docs/
│   ├── GUIDE.md            # build it yourself, step by step
│   ├── images/             # README images
│   ├── RISK-CATALOG.md     # 112 identity risks: 14 built, 98 planned
│   └── phase-1/ … phase-4/ # write-ups and redacted evidence
├── .env.example            # configuration template (placeholders only)
└── requirements.txt
```

## Limitations

- **Entra ID Free** can't show sign-in activity or Conditional Access, so dormant accounts are a coverage gap and findings assume nothing else blocks the risky access.
- **The executor applies two fix types so far** (`remove_app_owner`, `disable_user`). Fixes that need a judgement (which side of an SoD pair, which narrower permission) are done by hand from the approved proposal.
- **With Claude, finding text (names, evidence) leaves the laptop.** Object IDs and secrets never do; `provider = "ollama"` keeps everything local.
- **Small answer key** (16 + 5 items in a 60-person lab): it proves the rules work, not that they cover every real risk.
- Only application permissions of the tenant's own apps are assessed; delegated grants aren't collected yet.
- The collector still uses a client secret (read-only); the executor uses a certificate. Built for a lab with fictional people, not hardened for production.
- The risk catalog's 98 planned risks are a design backlog, not coverage; several need Entra ID P1/P2.

## Roadmap

| Phase | Focus | Status |
|---|---|---|
| 1 | Real identity data: lab, identities, seeding, planted problems, collector | **Complete** |
| 2 | Deterministic risk engine, effective access, grading, report | **Complete** (8/8, 0 false alarms) |
| 3 | AI explanations, approval queue, safe executor | **Complete** (10/10, first fix verified) |
| 4 | Red team: prompt injection, tampered files, stolen fixer credential, blind test; certificates; risk catalog | **Complete** (16/16, 0 false alarms) |

## Documentation

| Document | For |
|---|---|
| [docs/GUIDE.md](docs/GUIDE.md) | Building the whole project yourself, from an empty tenant |
| [docs/phase-4/README.md](docs/phase-4/README.md) | Phase 4 red team: four attacks on the tool, fixes and evidence |
| [docs/RISK-CATALOG.md](docs/RISK-CATALOG.md) | Every identity risk the project knows: built vs planned |
| [docs/phase-1/README.md](docs/phase-1/README.md) | Phase 1 record, every step and failure, with evidence |
| [docs/phase-2/README.md](docs/phase-2/README.md) | Phase 2: policy, effective access, detectors, grading |
| [docs/phase-3/README.md](docs/phase-3/README.md) | Phase 3: AI tests, approval, executor, lessons |
| [answer_key.md](answer_key.md) | The planted problems and what must not be flagged |

## License

See [LICENSE](LICENSE).
