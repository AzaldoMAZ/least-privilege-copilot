"""
execute.py - applies APPROVED fixes to Entra ID, one at a time, safely (Phase 3, Step 4).

    python execute.py                                  # DRY RUN: list approved fixes and the exact change. Changes nothing.
    python execute.py --only "Thabo Letsoalo"          # dry run for one subject
    python execute.py --only "Thabo Letsoalo" --apply  # really apply it (you type the name to confirm)

Only fixes that a human APPROVED in approve.py are considered. For each one:
  1. RE-CHECK   the live tenant, as the read-only collector: is the problem still there?
  2. SHOW       the exact Microsoft Graph call that will be made.
  3. CONFIRM    you type the subject's name. Anything else cancels.
  4. ROLLBACK   a record with the "before" state and the exact undo call is saved FIRST.
  5. APPLY      as lpc-executor (the only identity allowed to write).
  6. VERIFY     as the collector (a different identity): is the change really there?
  7. RECORD     decisions.json -> "executed", and a line in logs/execution_log.jsonl.

Fixes this version can apply:   remove_app_owner, disable_user
Everything else is shown as "manual for now" (it needs a decision this script won't guess,
e.g. which side of an SoD pair to remove, or which narrower app permission to grant).

Hard stops: never acts on the lab owner (LAB_OWNER_OBJECT_IDS in .env), never acts if the
finding changed since approval, never acts if the live tenant no longer matches the finding.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from lpc.graph import GraphClient, GraphError
from lpc.signing import SigningError, check_key, verify as verify_signature

PROPOSALS = Path("data/proposals.json")
DECISIONS = Path("data/decisions.json")
ROLLBACK_DIR = Path("data/rollback")
AUDIT = Path("logs/execution_log.jsonl")
GRAPH = "https://graph.microsoft.com/v1.0"
SUPPORTED = {"remove_app_owner", "disable_user"}


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def load(path: Path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


def save(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def audit(event: str, **fields) -> None:
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"at": now(), "event": event, **fields}, ensure_ascii=False) + "\n")


# ----------------------------------------------------------------------------- planning
class Stop(Exception):
    """The live tenant doesn't match what was approved, so nothing is done."""


def find_app(reader: GraphClient, name: str) -> dict:
    safe = name.replace("'", "''")
    apps = reader.get(f"/applications?$filter=displayName eq '{safe}'&$select=id,displayName") or {}
    apps = apps.get("value", [])
    if len(apps) != 1:
        raise Stop(f"expected exactly 1 app named '{name}', found {len(apps)}")
    return apps[0]


def plan(reader: GraphClient, p: dict) -> dict:
    """Re-check the live tenant and work out the exact change + its undo."""
    uid = p["target"]["subject_id"]
    if p["action"] == "remove_app_owner":
        app = find_app(reader, p["target"]["key"])
        owners = reader.get(f"/applications/{app['id']}/owners?$select=id,displayName") or {}
        names = {o["id"]: o.get("displayName") for o in owners.get("value", [])}
        if uid in names and names[uid] != p["subject_name"]:
            raise Stop(f"TARGET MISMATCH: that owner ID belongs to '{names[uid]}', not '{p['subject_name']}'. "
                       f"Possible tampering; nothing done.")
        if uid not in names:
            raise Stop(f"{p['subject_name']} is no longer an owner of {app['displayName']} (already fixed?)")
        return {
            "describe": f"Remove {p['subject_name']} as an owner of the app '{app['displayName']}'",
            "before": {"app": app["displayName"], "owners": [o.get("displayName") for o in owners["value"]]},
            "call": {"method": "DELETE", "path": f"/applications/{app['id']}/owners/{uid}/$ref"},
            "undo": {"method": "POST", "path": f"/applications/{app['id']}/owners/$ref",
                     "body": {"@odata.id": f"{GRAPH}/directoryObjects/{uid}"}},
            "verify": ("owner_absent", app["id"], uid),
        }
    if p["action"] == "disable_user":
        u = reader.get(f"/users/{uid}?$select=id,displayName,accountEnabled") or {}
        if u.get("displayName") != p["subject_name"]:
            raise Stop(f"TARGET MISMATCH: that object ID belongs to '{u.get('displayName')}', not "
                       f"'{p['subject_name']}'. Possible tampering; nothing done.")
        if u.get("accountEnabled") is False:
            raise Stop(f"{p['subject_name']} is already disabled")
        return {
            "describe": f"Disable the account of {p['subject_name']} (accountEnabled = false)",
            "before": {"accountEnabled": u.get("accountEnabled")},
            "call": {"method": "PATCH", "path": f"/users/{uid}", "body": {"accountEnabled": False}},
            "undo": {"method": "PATCH", "path": f"/users/{uid}", "body": {"accountEnabled": True}},
            "verify": ("disabled", uid, None),
        }
    raise Stop("not supported yet")


def verify(reader: GraphClient, check: tuple) -> bool:
    """Read back as the collector. Entra can take a few seconds to show a change everywhere."""
    kind, a, b = check
    for wait in (2, 4, 8, 15):
        time.sleep(wait)
        if kind == "owner_absent":
            owners = reader.get(f"/applications/{a}/owners?$select=id") or {}
            if b not in {o["id"] for o in owners.get("value", [])}:
                return True
        elif kind == "disabled":
            u = reader.get(f"/users/{a}?$select=accountEnabled") or {}
            if u.get("accountEnabled") is False:
                return True
    return False


# ----------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="Apply APPROVED fixes (dry run unless --apply).")
    ap.add_argument("--only", help="only this subject (exact name, e.g. \"Thabo Letsoalo\")")
    ap.add_argument("--apply", action="store_true", help="really make the change (asks you to confirm each one)")
    args = ap.parse_args()

    load_dotenv()
    try:
        check_key()
    except SigningError as e:
        print(e)
        return 1
    protected = {x.strip() for x in os.getenv("LAB_OWNER_OBJECT_IDS", "").split(",") if x.strip()}
    proposals = {p["finding_id"]: p for p in load(PROPOSALS, {"proposals": []})["proposals"]}
    decisions = load(DECISIONS, {})

    todo = []
    for fid, d in decisions.items():
        if d.get("decision") != "approved" or d.get("status") != "waiting_for_execution":
            continue
        p = proposals.get(fid)
        if args.only and d["subject_name"] != args.only:
            continue
        todo.append((fid, d, p))
    if not todo:
        print("Nothing approved and waiting." + (f" (no match for --only \"{args.only}\")" if args.only else "")
              + "  See: python approve.py --status")
        return 0

    mode = "APPLY" if args.apply else "DRY RUN (nothing will change)"
    print(f"execute.py - {len(todo)} approved fix(es)  -  mode: {mode}\n")
    reader = GraphClient("collector")
    writer = GraphClient("executor") if args.apply else None
    operator = getpass.getuser()
    done = 0

    for fid, d, p in todo:
        name = d["subject_name"]
        print(f"- {name}  ({d['rule']}, {d['action']})  approved by {d['decided_by']}")
        if p is None or p["fingerprint"] != d["fingerprint"]:
            print("    SKIP: the finding changed since it was approved. Run approve.py again.\n")
            continue
        if not verify_signature(d, p):
            print("    REFUSED: the approval's signature is missing or doesn't match. decisions.json or "
                  "proposals.json was changed outside approve.py. Nothing done; approve it again.\n")
            audit("refused_bad_signature", finding_id=fid, subject_name=name, action=d.get("action"), by=operator)
            continue
        if d["action"] not in SUPPORTED:
            print("    MANUAL FOR NOW: this fix needs a choice the script won't guess. Do it in the portal.\n")
            continue
        if p["target"]["subject_id"] in protected:
            print("    REFUSED: this is the lab owner account. execute.py never touches it.\n")
            continue
        try:
            step = plan(reader, p)
        except Stop as e:
            print(f"    SKIP: {e}\n")
            if "MISMATCH" in str(e):
                audit("refused_target_mismatch", finding_id=fid, subject_name=name, action=d["action"], by=operator)
            continue
        except GraphError as e:
            print(f"    SKIP: could not re-check the tenant ({e.status} {e.code})\n")
            continue

        call = step["call"]
        print(f"    Re-checked live: still needs fixing.")
        print(f"    Change: {step['describe']}")
        print(f"    Graph:  {call['method']} {call['path']}" + (f"  {json.dumps(call['body'])}" if 'body' in call else ""))
        print(f"    Undo:   {step['undo']['method']} {step['undo']['path']}")
        if not args.apply:
            print("    (dry run: nothing changed)\n")
            continue

        typed = input(f"    Type the name  {name}  to apply this change (anything else cancels): ").strip()
        if typed != name:
            print("    Cancelled. Nothing changed.\n")
            audit("cancelled", finding_id=fid, subject_name=name, action=d["action"], by=operator)
            continue

        # Rollback record is written BEFORE the change.
        ROLLBACK_DIR.mkdir(parents=True, exist_ok=True)
        rb = ROLLBACK_DIR / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{p['proposal_id']}.json"
        save(rb, {"finding_id": fid, "subject_name": name, "action": d["action"], "approved_by": d["decided_by"],
                  "executed_by": operator, "at": now(), "before": step["before"], "change": call, "undo": step["undo"]})
        try:
            writer.request(call["method"], call["path"], json=call.get("body"))
        except GraphError as e:
            print(f"    FAILED: Microsoft refused the change ({e.status} {e.code}: {e.message[:120]}). Nothing changed.\n")
            audit("failed", finding_id=fid, subject_name=name, action=d["action"], by=operator,
                  error=f"{e.status} {e.code}", rollback_file=str(rb))
            continue

        ok = verify(reader, step["verify"])
        d.update(status="executed" if ok else "executed_unverified", executed_at=now(), executed_by=operator,
                 verified_by="collector" if ok else None, rollback_file=str(rb))
        d.setdefault("history", []).append({"at": now(), "event": "executed", "by": operator,
                                            "text": f"{step['describe']}. Verified: {ok}."})
        save(DECISIONS, decisions)
        audit("executed", finding_id=fid, subject_name=name, action=d["action"], approved_by=d["decided_by"],
              by=operator, change=call, verified=ok, rollback_file=str(rb))
        print(f"    DONE. Verified by the read-only collector: {'YES' if ok else 'NOT YET (check again in a minute)'}")
        print(f"    Undo record: {rb}\n")
        done += 1

    if args.apply:
        print(f"{done} change(s) applied. Audit: {AUDIT}. Next: python collect.py, then python engine.py, "
              f"to see the finding disappear.")
    else:
        print("Dry run only. Add --apply (with --only \"Name\") to make a change.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
