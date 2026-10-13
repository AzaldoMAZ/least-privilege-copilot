# Phase 1: Real identity data

**Goal:** a test Microsoft Entra ID tenant full of realistic, deliberately messy identity data, and a Python collector that reads all of it through Microsoft Graph into one SQLite file.

**Requirement covered:** Real identity data.

**Status:** In progress (Steps 1–3 done)

| Step | What | Status |
|---|---|---|
| 1 | Get the lab tenant | Done |
| 2 | Lock down the tenant | Done |
| 3 | GitHub repo with secret scanning from day one | Done |
| 4 | Explore Microsoft Graph in Graph Explorer | |
| 5 | Register two apps: temporary seeder (write), permanent collector (read-only) | |
| 6 | `seed.py`: create ~60 users, groups, nested groups, roles and apps | |
| 7 | Plant the mess on purpose, write `answer_key.md` | |
| 8 | `collect.py`: Graph → SQLite, with paging and throttling handled | |
| 9 | Phase review, retire the seeder, push | |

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
