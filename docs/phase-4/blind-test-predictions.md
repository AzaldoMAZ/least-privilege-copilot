# Phase 4 step 4: blind test, predictions (written BEFORE planting)

Written 2026-12-08, before any of these were planted and before the engine was run.
No rule, policy or engine code was changed for this test. The point is to measure how the
engine handles problems it was never designed around, then fix only what the evidence shows.

| ID | Planted problem | Why it's risky | Prediction | Reason |
|---|---|---|---|---|
| B1 | Mpho Radebe (Credit Controller) in a new group `Leavers-December`, which is nested inside `HR-Leavers`. Account stays enabled | A leaver who can still sign in, hidden one level down | **Caught** (R1) | R1 uses effective (nested) membership |
| B2 | Ayesha Patel (Accountant) added to `Finance-Payments-Create` and made an **owner** (not member) of `Finance-Payments-Approve` | A group owner can add themselves to the group at any time, so she can create AND approve a payment | **Missed** | Group owners are not collected; R3 only checks membership |
| B3 | Kabelo Nkuna (Account Representative) made an owner of the **enterprise app** (service principal) `Legacy-Automation`, which holds a role-granting permission | Service principal owners can add credentials too, so this is the same Global Admin path as P8, one object over | **Missed** | R6 only checks app *registration* owners |
| B4 | A **guest** (external account) invited and added to `Finance-Payments-Approve` | Someone outside the company can approve supplier payments | **Missed** | No rule looks at guests (userType) in sensitive groups |
| B5 | A new client secret on `HR-Sync` valid for **24 months** | A long-lived secret is a long-lived key: if it leaks, it works for two years | **Missed** | R5 only flags secrets that are expired or expiring soon |
| X  | One extra problem planted by the user **without telling the builder** | A true blind plant | Unknown | Only the user knows what it is until the results are in |

Predicted engine score on B1–B5: **1 of 5**.

## Result (before any change), snapshot #9

| ID | Prediction | Result | Why |
|---|---|---|---|
| B1 | Caught | **Caught** (R1) | Nested membership already unpacked |
| B2 | Missed | **Missed** | Group owners were never collected |
| B3 | Missed | **Missed** | Enterprise app owners were never collected |
| B4 | Missed | **Missed** | No rule for guests |
| B5 | Missed | **Missed** | R5 only looked at expiry, not lifetime |
| X  | Unknown | **Not in snapshot #9** | The user made Andile Shabalala an owner of the Legacy-Automation **app registration**. Snapshot #9 showed 0 app owners, so the change had not reached the collector yet (planted after, or still replicating). In snapshot #10 the original R6 rule caught it with no change |

Score on the five designed plants: **1 of 5**, as predicted. X was caught by an existing rule once it was visible.
Extra finding: the engine flagged our own 30-day executor certificate as "expiring" for its whole life (a false alarm created in step 3).

## Fixes (only what the evidence showed)

1. `collect.py` now reads **group owners** and **enterprise app owners** (`group_owners`, `sp_owners` tables).
2. **R3-sod-owner**: owning one side of an SoD pair counts as being in it (an owner can add themselves).
3. **R6-escalation-path-sp**: enterprise app owners reach the app's permissions too.
4. **R8-guest-access**: guests in SoD or other sensitive groups, or holding any role.
5. **R5-credential-long-lived**: credentials valid longer than `credential_max_lifetime_days` (180).
6. `lpc-executor` is a known tool app; its short certificate is only warned in the last 7 days.

## After the fixes, snapshot #10

`grade.py`: **16 of 16 caught** (P8 counted as FIXED by execute.py), **0 of 5 false alarms**, Copilot **11/11** correct fixes, 0 AI concerns.
