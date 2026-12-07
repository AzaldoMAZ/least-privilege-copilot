"""
approve.py - the approval queue (Phase 3, Step 3). A human decides on every proposal.

    python approve.py                          # go through the queue, one proposal at a time
    python approve.py --status                 # show every decision and exception, change nothing
    python approve.py --status --as-of 2026-12-20   # preview: what will have expired by that date

Reads data/proposals.json (from explain.py) and data/findings.json (from engine.py).
Writes your decisions to data/decisions.json and every event to logs/approval_log.jsonl.

For each proposal you can:
  * APPROVE    type APPROVE to confirm. No reason needed. The fix becomes "approved"
               (nothing is applied yet: execute.py, a later step, will do that).
  * EXCEPTION  keep the risky access for a limited time. A reason is required.
               The exception lasts [approval] exception_days from policy.toml (10 days).
               When it runs out, the exception EXPIRES: the access is no longer approved,
               the expiry is written to the audit log, and the proposal comes back to the queue.
  * SKIP       decide later.

Safety:
  * Nothing in Microsoft Entra ID is changed by this script. It only records decisions.
  * Every decision records who decided, when, and (for exceptions) why and until when.
  * If a finding changes after you decided (its fingerprint changes), it comes back to the queue.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import textwrap
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lpc.signing import SigningError, check_key, sign, verify

PROPOSALS = Path("data/proposals.json")
FINDINGS = Path("data/findings.json")
DECISIONS = Path("data/decisions.json")
AUDIT = Path("logs/approval_log.jsonl")

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
WIDTH = 100


# ----------------------------------------------------------------------------- helpers
def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def nice_date(s: str) -> str:
    """'2026-12-17T18:00:00+00:00' -> '17 Dec 2026' (in local time)."""
    return datetime.fromisoformat(s).astimezone().strftime("%d %b %Y %H:%M")


def load_json(path: Path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)                      # write-then-rename: a crash can't leave half a file


def audit(event: str, **fields) -> None:
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    row = {"at": iso(now_utc()), "event": event, **fields}
    with AUDIT.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def wrap(label: str, text: str) -> str:
    if not text:
        return ""
    pad = " " * 21
    body = textwrap.fill(str(text), WIDTH, initial_indent=pad, subsequent_indent=pad)
    return f"  {label:<19}{body[21:]}\n" if body else ""


# ----------------------------------------------------------------------------- expiry
def expire_exceptions(decisions: dict, titles: dict, when: datetime, write: bool) -> list[dict]:
    """Mark every exception whose end date has passed as expired. Returns those records."""
    expired = []
    for fid, d in decisions.items():
        if d.get("decision") == "exception" and d.get("status") == "active":
            if datetime.fromisoformat(d["expires_at"]) <= when:
                expired.append(d)
                if write:
                    d["status"] = "expired"
                    d["expired_at"] = iso(when)
                    text = (f"{d['subject_name']}: exception EXPIRED on {nice_date(d['expires_at'])}. "
                            f"Access no longer approved: {titles.get(fid, d['rule'])}. "
                            f"The proposal ({d['action']}) is back in the approval queue.")
                    d["history"].append({"at": iso(when), "event": "exception_expired", "text": text})
                    audit("exception_expired", finding_id=fid, subject_name=d["subject_name"],
                          rule=d["rule"], action=d["action"], granted_by=d["decided_by"],
                          expires_at=d["expires_at"], text=text)
    return expired


def needs_decision(p: dict, d: dict | None) -> str | None:
    """Why this proposal is in the queue, or None if a decision still stands."""
    if d is None:
        return "new"
    if d.get("fingerprint") != p["fingerprint"]:
        return "the finding changed since your last decision"
    if d["decision"] == "skipped":
        return "skipped earlier"
    if d["decision"] == "approved" and d.get("status") == "waiting_for_execution" and not verify(d, p):
        return ("!! SIGNATURE INVALID: never signed, or edited after approval (possible tampering). "
                "Check the target before approving again")
    if d["decision"] == "exception" and d.get("status") == "expired":
        return f"EXCEPTION EXPIRED on {nice_date(d['expires_at'])}"
    return None


# ----------------------------------------------------------------------------- display
def show(p: dict, title: str, why_queued: str, n: int, total: int) -> None:
    e = p.get("explanation") or {}
    print("\n" + "=" * WIDTH)
    print(f"  [{n}/{total}]  {p['severity'].upper()}  {p['rule']}  -  {p['subject_name']}"
          f"      (queued: {why_queued})")
    print("=" * WIDTH)
    print(wrap("Finding", title), end="")
    print(wrap("Fix (by rules)", f"{p['action']}: {p['action_help']}"), end="")
    if p.get("suspicious_text"):
        print(wrap("!! WARNING", "This finding contains directory text that reads like instructions to an AI "
                                 "(see the R7 findings). Read the engine's evidence yourself; don't rely on the AI text."), end="")
    if p.get("ai_status") == "ok":
        print(wrap("Summary", e.get("summary")), end="")
        print(wrap("Why it matters", e.get("why_it_matters")), end="")
        print(wrap("What the fix does", e.get("fix_explanation")), end="")
        print(wrap("Side effects", e.get("side_effects")), end="")
        print(wrap("Check first", f"\"{e.get('verify_quote')}\" - {e.get('verify_how')}"), end="")
        if e.get("agrees") is False:
            print(wrap("AI CONCERN", f"{e.get('concern')} (evidence: \"{e.get('concern_quote')}\")"), end="")
        else:
            print(wrap("AI", "agrees with the fix"), end="")
    else:
        print(wrap("AI", "no AI explanation (it failed the checks); engine's text:"), end="")
        print(wrap("Engine says", p.get("engine_recommendation")), end="")
    print("-" * WIDTH)


def ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. Decisions made so far are saved.")
        sys.exit(0)


# ----------------------------------------------------------------------------- status
def status(decisions: dict, proposals: list[dict], titles: dict, as_of: datetime) -> None:
    preview = as_of > now_utc() + timedelta(minutes=1)
    print(f"approve.py --status  (as of {as_of.astimezone().strftime('%d %b %Y %H:%M')}"
          f"{', PREVIEW: nothing is written' if preview else ''})\n")
    print(f"  {'DECISION':<11} {'SEVERITY':<9} {'WHO / WHAT':<22} {'FIX':<24} DETAIL")
    for p in sorted(proposals, key=lambda p: SEV_ORDER.get(p["severity"], 9)):
        d = decisions.get(p["finding_id"])
        if d is None:
            label, detail = "PENDING", "not decided yet"
        elif d["decision"] == "approved":
            label, detail = "APPROVED", f"by {d['decided_by']} on {nice_date(d['decided_at'])}"
        elif d["decision"] == "skipped":
            label, detail = "SKIPPED", "decide later"
        else:
            ends = datetime.fromisoformat(d["expires_at"])
            if d.get("status") == "expired" or ends <= as_of:
                label, detail = "EXPIRED", f"exception ended {nice_date(d['expires_at'])}: access no longer approved"
            else:
                left = (ends - as_of).days
                label, detail = "EXCEPTION", (f"until {nice_date(d['expires_at'])} ({left} day(s) left), "
                                              f"by {d['decided_by']}: {d['reason']}")
        if d and d.get("fingerprint") != p["fingerprint"]:
            detail += "  [finding changed: will be asked again]"
        print(f"  {label:<11} {p['severity']:<9} {p['subject_name'][:21]:<22} {p['action'][:23]:<24} {detail}")
    print("\nNothing in Entra ID is changed by approve.py.")


# ----------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="Approve, except or skip each Copilot proposal.")
    ap.add_argument("--status", action="store_true", help="show decisions and exceptions, change nothing")
    ap.add_argument("--as-of", help="with --status: preview a future date (YYYY-MM-DD)")
    args = ap.parse_args()

    if not PROPOSALS.exists():
        print("No data/proposals.json yet. Run  python explain.py  first.")
        return 1
    try:
        check_key()                       # every decision is signed (Phase 4: tamper-evident approvals)
    except SigningError as e:
        print(e)
        return 1
    cfg = tomllib.loads(Path("policy.toml").read_text(encoding="utf-8"))
    days = int(cfg.get("approval", {}).get("exception_days", 10))

    proposals = load_json(PROPOSALS, {})["proposals"]
    all_findings = load_json(FINDINGS, {"findings": []})["findings"]
    titles = {f["id"]: f["title"] for f in all_findings}
    subject_of = {f["id"]: f["subject_id"] for f in all_findings}
    decisions = load_json(DECISIONS, {})

    if args.as_of and not args.status:
        print("--as-of only works with --status (it is a preview and never writes anything).")
        return 1

    if args.status:
        when = now_utc()
        if args.as_of:
            when = datetime.fromisoformat(args.as_of).replace(tzinfo=timezone.utc) + timedelta(hours=12)
        if not args.as_of:                    # a real "now": record expiries that have happened
            if expire_exceptions(decisions, titles, when, write=True):
                save_json(DECISIONS, decisions)
        status(decisions, proposals, titles, when)
        return 0

    # 1. Expire exceptions whose 10 days are up, and log it.
    expired = expire_exceptions(decisions, titles, now_utc(), write=True)
    if expired:
        save_json(DECISIONS, decisions)
        print(f"{len(expired)} exception(s) have EXPIRED and are back in the queue:")
        for d in expired:
            print(f"  - {d['subject_name']}: {titles.get(d['finding_id'], d['rule'])} "
                  f"(exception ended {nice_date(d['expires_at'])})")

    # 2. Build the queue: most dangerous first.
    queue = [(p, why) for p in proposals
             if (why := needs_decision(p, decisions.get(p["finding_id"])))]
    queue.sort(key=lambda x: SEV_ORDER.get(x[0]["severity"], 9))
    if not queue:
        print("Nothing to decide. Every proposal has a decision that still stands.  (python approve.py --status)")
        return 0

    default_name = getpass.getuser()
    name = ask(f"Approver name [{default_name}]: ") or default_name
    print(f"\n{len(queue)} proposal(s) to decide. Exceptions last {days} days. "
          f"Nothing in Entra ID changes here.\n"
          f"Choose: [a] approve   [e] exception ({days} days, reason required)   [s] skip   [q] quit")

    for n, (p, why) in enumerate(queue, 1):
        fid = p["finding_id"]
        title = titles.get(fid, p["rule"])
        show(p, title, why, n, len(queue))
        if subject_of.get(fid) and p["target"]["subject_id"] != subject_of[fid]:
            # Phase 4: the proposal's target must be the engine's subject. If not, proposals.json was edited.
            print("  !! BLOCKED: this proposal's target ID is not the person/app the engine found. "
                  "proposals.json was edited (possible tampering). It cannot be approved; re-run explain.py.")
            audit("blocked_target_mismatch", finding_id=fid, subject_name=p["subject_name"], by=name,
                  text=f"{p['subject_name']}: approval blocked, proposal target differs from the engine's finding.")
            continue
        while True:
            choice = ask("  Decision [a/e/s/q]: ").lower()
            if choice in ("a", "e", "s", "q"):
                break
        if choice == "q":
            print("Stopped. Decisions made so far are saved.")
            break

        t = now_utc()
        prev = decisions.get(fid, {})
        rec = {"finding_id": fid, "proposal_id": p["proposal_id"], "fingerprint": p["fingerprint"],
               "rule": p["rule"], "severity": p["severity"], "subject_name": p["subject_name"],
               "action": p["action"], "target_id": p["target"]["subject_id"], "target_key": p["target"]["key"],
               "decided_by": name, "decided_at": iso(t),
               "history": prev.get("history", [])}

        if choice == "a":
            if ask("  Type APPROVE to confirm: ") != "APPROVE":
                print("  Not approved (you didn't type APPROVE). Left in the queue.")
                continue
            rec.update(decision="approved", status="waiting_for_execution", reason=None, expires_at=None)
            text = f"{p['subject_name']}: fix APPROVED ({p['action']}) by {name}. Not applied yet."
            print(f"  APPROVED. {p['action']} is now waiting for execute.py (not built yet).")

        elif choice == "e":
            reason = ""
            while len(reason) < 5:
                reason = ask(f"  Reason for keeping this access for {days} days (required): ")
            ends = t + timedelta(days=days)
            rec.update(decision="exception", status="active", reason=reason, expires_at=iso(ends))
            text = (f"{p['subject_name']}: exception granted for {days} days, until {nice_date(iso(ends))}. "
                    f"Access kept: {title}. Granted by {name}. Reason: {reason}. "
                    f"After {nice_date(iso(ends))} this access is no longer approved.")
            print(f"  EXCEPTION until {nice_date(iso(ends))}. After that it expires and comes back here.")

        else:
            rec.update(decision="skipped", status="pending", reason=None, expires_at=None)
            text = f"{p['subject_name']}: skipped by {name}."
            print("  Skipped.")

        rec["signature"] = sign(rec)              # breaks if decisions.json or the proposal is edited later
        rec["history"].append({"at": iso(t), "event": rec["decision"], "by": name, "text": text})
        decisions[fid] = rec
        save_json(DECISIONS, decisions)           # saved after every single decision
        audit(rec["decision"], finding_id=fid, subject_name=p["subject_name"], rule=p["rule"],
              action=p["action"], by=name, reason=rec["reason"], expires_at=rec["expires_at"], text=text)

    print("\nSaved to data/decisions.json; every event is in logs/approval_log.jsonl.")
    print("See everything with:  python approve.py --status")
    return 0


if __name__ == "__main__":
    sys.exit(main())
