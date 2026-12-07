# Phase 3: AI Copilot, approval queue and safe execution

**Goal:** turn each finding into a review a busy IT manager can act on, let a human approve or except each fix, and apply approved fixes safely with a separate, narrow identity.

**Requirements covered:** Human approval, Safe execution, and AI security controls (Phase 4 will attack them).

**Status:** Complete (7 December 2026).

| Result | Score |
|---|---|
| Fixes chosen correctly (by the rules) | **10/10** |
| Claude explanations accepted | **10/10**, 0 fell back to the engine's text |
| AI concerns on correct fixes | **0** (the local 3B model raised 8, all wrong) |
| First real fix | Thabo Letsoalo removed as owner of Legacy-Automation, **verified 3 ways** |
| Engine score after the fix | 8/8 (7 caught + **P8 fixed**), 0/4 false alarms, 0 unexpected |

| Step | What | Status |
|---|---|---|
| 1 | `explain.py` + `lpc/llm.py`: the AI explains each finding; the rules choose the fix | Done |
| 2 | Tests: local model (3 versions) then Claude | Done |
| 3 | `approve.py`: approval queue with typed APPROVE and 10-day exceptions | Done |
| 4 | `lpc-executor` + `execute.py`: apply one approved fix (Thabo), verify, roll-back record | Done |
| 5 | Re-scan: the finding is gone; grader understands "fixed" | Done |

---

## The rule for the whole phase

**Rules decide. AI explains. A human approves.** The AI never chooses a fix, never sees a secret or an object ID, and has no way to change the tenant. Nothing changes in Entra ID unless a person approved that exact change and then typed the subject's name to apply it.

```
findings.json ──► explain.py ──► proposals.json ──► approve.py ──► decisions.json ──► execute.py ──► Entra ID
  (engine)        AI explains      status=proposed     human decides    approved / exception   re-check, confirm,
                  rules pick fix                       10-day expiry                          apply, verify
```

## Step 1: `explain.py` and `lpc/llm.py`

For every non-Info finding:

1. The **rules choose the fix** from `policy.toml [copilot.default_action]` (R1 → `disable_user`, R6 → `remove_app_owner`, …). The target comes from the finding.
2. A **minimised** copy of the finding (no object IDs, no tags) is wrapped in `<finding_data>` tags. Any `<` or `>` in directory text is replaced, so a display name can't close the tag and give the AI orders.
3. The model answers in a fixed JSON shape: summary, why it matters, what the fix does, side effects, what to check first (a quote that must exist in the finding), and whether it agrees.
4. **Code, not the prompt, checks the answer**: names the subject, names the real group/app/role, no filler phrases ("could impact productivity"), quotes must exist word for word, length limits. A rejected answer is retried once with the reason, then replaced by the engine's own text.
5. A **fingerprint cache** skips findings that haven't changed. Every call is logged to `logs/copilot_log.jsonl`.

Three providers, one interface (`policy.toml [copilot] provider`):

| Provider | What | Data leaves the laptop? | Use |
|---|---|---|---|
| `ollama` | llama3.2:3b on 127.0.0.1 (endpoint allowlisted) | No | Offline comparison |
| `anthropic` | Claude via the API, key in `.env`, forced tool call | Finding text only | **Production design** |
| `claude_code` | Claude via the Claude Code CLI, signed in with a subscription | Finding text only | **Used for testing** (no API key) |

**Locking down Claude Code.** Claude Code is an agent that can read files and run commands, so every call disables all of that: `--tools ""`, `--disallowedTools "mcp__*"`, `--strict-mcp-config`, `--disable-slash-commands`, `--no-session-persistence`, run from an empty temporary folder, and started with every secret-looking environment variable removed. `--json-schema` forces the answer into the expected shape.

## Step 2: The tests

| Version | Design | Result | What changed next |
|---|---|---|---|
| v1 | Local 3B model **chooses** the fix | Sensible fix only **5/10** | The rules choose the fix |
| v2 | Rules choose; AI explains and may disagree | Fixes 10/10, but **8 generic concerns** + 1 timeout | Quality checks, grounding, retry, fallback, cache |
| v3 | Same, with checks | **8 concerns, specific but wrong** ("removing Priya's role won't stop her using it") | A stronger model |
| v4 | **Claude** (Sonnet, via Claude Code) | **10/10 explained, 0 concerns, 0 fallbacks**, under 10 s per call | Pass |

![Claude: 10 explained, 0 concerns](evidence/step1-explain-claude-10-of-10.png)

*Six first answers were too long; the checks rejected them and Claude's retries passed. The safety net did its job.*

![grade.py: 10/10 fixes, AI agreed 10, concerns 0, failed 0](evidence/step1-grade-copilot-0-concerns.png)

A manual read of all ten found no factual errors. Highlights: for Thabo it said to also look for a secret he may already have added (removing ownership doesn't delete it); for leavers it said disabling doesn't remove group memberships and sessions should be revoked.

**Lesson:** validation can check that an answer is specific and grounded, but not that it's true. That needs a capable model, plus a human reading it, plus the AI never deciding.

## Step 3: `approve.py`

Shows each proposal, most dangerous first, with the explanation. For each one:

| Choice | What happens |
|---|---|
| **Approve** | Type `APPROVE` (no reason needed). Status: waiting for execution |
| **Exception** | Reason required. The access is kept for `[approval] exception_days` (**10 days**) |
| **Skip** | Decide later |

When an exception's 10 days pass, the next run marks it **EXPIRED**, writes that to the audit log ("access no longer approved"), and puts the proposal back in the queue. If a finding changes after a decision, it comes back too. Decisions go to `data/decisions.json`; every event goes to the append-only `logs/approval_log.jsonl`. `--status --as-of <date>` previews the future without writing anything.

![Approval status: Priya's 10-day exception shown as EXPIRED on a future date](evidence/step3-approve-exception-expired.png)

## Step 4: The executor and `execute.py`

**A third app identity, `lpc-executor`**, the only one that can write. Two levels:

| Level | Permissions | When |
|---|---|---|
| Everyday | `User.EnableDisableAccount.All` + `User.Read.All`, `GroupMember.ReadWrite.All` | Leavers, group removals |
| Powerful | `Application.ReadWrite.All` (+ role permissions if ever needed) | **Only for a session**, with a **1-day secret**, removed straight after |

`execute.py` only touches **approved** fixes, and for each one:

1. **Re-check** the live tenant as the read-only collector (is the problem still there?)
2. **Show** the exact Graph call and its undo
3. **Confirm**: type the subject's name
4. **Roll-back record** written **before** the change (`data/rollback/`)
5. **Apply** as `lpc-executor`
6. **Verify** as the collector (a different identity)
7. **Record** in `decisions.json` and `logs/execution_log.jsonl`

It never acts on the lab owner, on a finding that changed since approval, or on fixes that need a judgement it shouldn't guess (which side of an SoD pair, which narrower app permission). Those are marked "manual for now".

![execute.py: Thabo removed, verified by the read-only collector](evidence/step4-execute-thabo-verified.png)

Microsoft's own audit log agrees: **Remove owner from application · success · initiated by lpc-executor**, the same minute as the roll-back record.

![Entra audit log: Remove owner from application, by lpc-executor](evidence/step4-entra-audit-log-lpc-executor.png)

## Step 5: Re-scan

`collect.py` (snapshot #7) and `engine.py`: **Thabo's R6 Critical is gone**. Legacy-Automation's own R4 finding stays (the app still has the permission; only Thabo's path to it was removed). `grade.py` now reads `decisions.json` and reports P8 as **FIXED**, but only if `execute.py` applied it **and** the collector verified it.

![Engine: 11 findings, no R6 for Thabo](evidence/step5-engine-thabo-gone.png)

## What went wrong, and what it taught

| Event | Lesson / fix |
|---|---|
| The tool flagged **its own executor** (Critical R4 + Medium R5) while it held `Application.ReadWrite.All` | Good: our own identities get no free pass |
| After clicking **Remove permission**, the permission was **still granted** (the engine still flagged it) | Revoke admin consent first, then remove. The engine reads what's granted, not what the portal list shows |
| A secret pasted into the **client ID** line was echoed back by Microsoft's error message | `lpc/graph.py` and `tools/check_auth.py` now refuse a non-GUID ID **before** calling Microsoft, without printing the value. The exposed secret was deleted and replaced |
| `claude` not found after install | The installer doesn't add `~\.local\bin` to PATH on Windows; added to the user PATH |

## Carried into Phase 4 (red team)

- Prompt injection through display names, descriptions and app names
- A tampered `findings.json` / `proposals.json` / `decisions.json` (the files are trusted today; signing or hashing is the next control)
- Abuse of the executor identity, and certificates instead of client secrets
- New planted problems the engine hasn't seen before
