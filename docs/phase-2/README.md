# Phase 2: Risk detection engine

**Goal:** a deterministic engine (no AI) that reads the Phase 1 snapshot, finds risky access, explains every finding with evidence and assumptions, and is graded against the answer key planted in Phase 1 Step 7.

**Requirement covered:** Risk detection. It also lays the ground for the AI security controls: the engine, not an LLM, decides what is a finding.

**Status:** Complete (29 October 2026). Score on the real tenant: **8/8 caught, 0/4 false alarms, 0 unexpected.**

| Step | What | Status |
|---|---|---|
| 1 | `policy.toml`: write down the rules, and agree the finding format | Done |
| 2 | Fresh snapshot (`collect.py`, snapshot #4) | Done |
| 3 | Effective access: nested groups with paths (`lpc/access.py`) | Done |
| 4 | Six detectors (`lpc/rules.py`, `engine.py`) | Done |
| 5 | Readable report (`report.py`) | Done |
| 6 | Self-grading against the answer key (`grade.py`, `answer_key.json`) | Done |
| 7 | Docs and push | Done |

---

## Step 1: The policy file

The engine can't know that a sales rep with User Administrator is wrong unless something says what's **right**. `policy.toml` holds the company's rules, separate from the code, so an auditor can review the policy without reading Python.

| Section | Rule |
|---|---|
| `roles.allowed_by_job_title` | Helpdesk Technician → Helpdesk Administrator. IT Manager → User Administrator. Any other role on any other job is not allowed |
| `roles.privileged` | Critical tier (Global Administrator, Privileged Role Administrator…) and High tier (User Administrator, Application Administrator…) |
| `roles.exempt` | Approved Global Admin accounts. Their object IDs live in `.env` (`LAB_OWNER_OBJECT_IDS`), so the lab owner's account ID is never published |
| `leavers.hr_group` | `HR-Leavers`: anyone in it must be disabled |
| `sod` | `Finance-Payments-Create` and `Finance-Payments-Approve` must never overlap |
| `apps` | Critical and High Graph application permissions, the project's own tool apps, and a 30-day credential warning window |
| `paths.role_granting_permissions` | App permissions that can assign directory roles |
| `coverage_gaps` | What Entra ID Free can't show: sign-in activity (dormant accounts) and Conditional Access |

**Decision: dormant accounts.** Sign-in activity needs Entra ID P1/P2 (proved in Phase 1 Step 4d). Rather than guess, the engine reports dormant-account detection as a **coverage gap**. A tool that says clearly what it can't see is more trustworthy than one that quietly skips it.

**Finding format.** Every finding has: rule, title, severity, subject, **evidence**, **path** (when access is indirect), **assumptions**, **not checked**, **confidence** (Potential / Likely / Validated) and a suggested fix.

## Step 2: Fresh snapshot

`python collect.py` produced snapshot #4: 506 rows, with the same users, groups and memberships as before. HR-Sync's secret had passed its 28 October expiry, so P7 is now "expired credential still attached".

## Step 3: Effective access

The snapshot stores only **direct** memberships. `lpc/access.py` follows groups inside groups:

- **Breadth-first search**, so each person gets their **shortest** path.
- A **seen set**, so two groups that contain each other can't cause an infinite loop (tested).
- The **path** is kept, so findings can say how access is reached.

`tools/show_access.py "Finance-Payments-Approve"` compares the two views:

![Effective access: Fatima found as a nested approver](evidence/step3-effective-access-fatima.png)

*The engine found Fatima as a NESTED approver from data that never lists her directly: `Fatima Ebrahim -> Finance-Month-End -> Finance-Payments-Approve`.*

## Step 4: Six detectors

| Rule | Detects | Catches |
|---|---|---|
| R1 leaver-active | HR-Leavers members still enabled. High if they hold roles or SoD groups | P1 Johan (Medium), Tumelo (High: still in Payments-Create) |
| R2 excessive-role | Role vs job title, using the policy. Roles on groups expanded to members | P2 Refilwe, P3 Priya. Lerato and the Helpdesk team match policy, so they're not flagged. The lab owner is Info |
| R3 sod | Effective members of both sides of a conflict, flagging nesting | P4 Bongani, P5 Fatima (hidden by nesting) |
| R4 app-permission | Dangerous Graph application permissions on the tenant's own apps | P6 HR-Sync (High), Legacy-Automation (Critical, related to P8). The retired seeder is Info |
| R5 credential | Secrets or certificates expiring within 30 days, or expired | P7 HR-Sync (expired, still attached) |
| R6 escalation-path | Owners of apps that can assign directory roles | P8 Thabo: owns → app → RoleManagement.ReadWrite.Directory → Global Admin |

The engine was tested first against a fake snapshot shaped like the lab, then on the real tenant. The results were identical.

![engine.py on the real tenant](evidence/step4-engine-12-findings.png)

*12 findings: 3 Critical, 5 High, 2 Medium, 2 Info, plus the two coverage gaps.*

## Step 5: Readable report

`report.py` turns `data/findings.json` into `exports/risk-report.html`: severity tiles, then one card per finding with evidence, assumptions, what wasn't checked, the access path and a suggested fix. Both output files are git-ignored because they name real accounts in the tenant.

![Risk report](evidence/step5-risk-report.png)

## Step 6: Grading

`answer_key.json` is the machine-readable twin of `answer_key.md`. `grade.py` reports:

- **CAUGHT / MISSED** for P1–P8. Each needs the right rule on the right subject, and P5 must also be marked as nested.
- **CLEAN / FALSE ALARM** for N1–N4.
- **UNEXPECTED** for any other non-Info finding.
- Info findings are notes, not accusations, so they never count as false alarms.

**The grader was tested against itself.** With Fatima's finding deleted and a fake finding about Lerato added, it correctly reported 7/8 and 1 false alarm.

![Perfect score](evidence/step6-grade-perfect-score.png)

*Real tenant: caught 8/8, false alarms 0/4, unexpected 0.*

## Lessons

- **Rules belong in policy, not code.** The engine stays the same, and the company's definition of "allowed" can change in a readable file.
- **Same role, different verdict.** User Administrator is fine for the IT Manager and a finding for a sales rep. Counting roles is not enough; you have to compare them with the job.
- **Effective access is the whole game.** Fatima (nesting) and Thabo (app ownership) are invisible to any check that looks only at direct data.
- **A grader must be able to fail.** Testing it with deliberately broken findings proved a perfect score means something.
- **Say what you can't see.** Coverage gaps are reported, not hidden.

## Carried into Phase 3

- An LLM explains each finding in plain English and drafts a least-privilege fix, using `findings.json` as its only input. **The AI suggests and never decides.**
- A human approval queue, and a safe executor with dry run, permission check and rollback.
- Treat directory text (names, descriptions) as **untrusted input** to the AI, which sets up Phase 4's prompt-injection tests.
