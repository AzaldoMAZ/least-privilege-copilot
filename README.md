# Least-Privilege Copilot

AI-assisted IAM analyst for Microsoft Entra ID: finds risky access, explains it, and only acts with human approval.

> **Status:** Phase 1 in progress (lab tenant + collector). Built in public, one phase at a time.

## What it does

Least-Privilege Copilot reads a Microsoft Entra ID tenant through Microsoft Graph, works out what every identity can *really* do (including access gained through nested groups), and flags risky access:

- excessive permissions, for people and for apps
- dormant and orphaned accounts
- risky group memberships
- potential privilege-escalation paths to Global Administrator

A plain-English AI layer explains each finding and drafts fixes. **Nothing changes without an authorised human approving it.**

## Requirements this project is built against

| Requirement | What it means here |
|---|---|
| Real identity data | Reads a real (test) Entra ID tenant through Microsoft Graph, not made-up files |
| Risk detection | Excessive permissions, dormant accounts, risky group memberships, escalation paths |
| Human approval | Sensitive access changes need an authorised approver, recorded with name, time and reason |
| Safe execution | Dry run by default, permission checks, a rollback step for every change, full audit trail |
| AI security controls | The AI can read and suggest, never grant privileges. Directory text is treated as untrusted data |

## Detected is not exploitable

A detected attack path is a **hypothesis**, not proof. Every finding records its evidence, the path, the **assumptions** that must hold for it to work, what was **not checked** (for example Conditional Access or MFA strength), and a confidence level:

- **Potential:** the directory data shows the path could exist
- **Likely:** common blockers that can be read were checked
- **Validated:** safely tested end to end, in the lab tenant only

## Phases

| Phase | Focus | Status |
|---|---|---|
| 1 | Real identity data: lab tenant, app registrations, seeding, Graph collector | In progress |
| 2 | Risk detection engine (no AI) | Planned |
| 3 | Copilot: AI explanations, approval queue, safe executor | Planned |
| 4 | Attack the Copilot (prompt injection), audit, before/after | Planned |

Each phase has a write-up in [`docs/`](docs/).

## Repository layout

```
.
├── docs/
│   └── phase-1/           # phase write-up + redacted evidence
├── tools/
│   ├── scan_secrets.py    # blocks commits that contain secrets or private identifiers
│   └── install_hook.py    # installs the scanner as a git pre-commit hook
├── data/                  # local tenant snapshot (git-ignored)
├── .env.example           # settings template, placeholders only
└── requirements.txt
```

## Getting started

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python tools/install_hook.py      # turn on the secret scanner for this clone
copy .env.example .env            # then fill in real values (never committed)
```

## Safety

- Runs only against a **lab tenant** with **fake people**. Never point it at an organisation's tenant without written permission.
- Secrets live in `.env`, which Git ignores. A pre-commit hook and GitHub secret scanning both check for leaks.
- Screenshots in `docs/` are redacted: no emails, tenant IDs or secrets.

## License

MIT
