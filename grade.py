"""
grade.py - mark the risk engine against the answer key (Phase 2, Step 6).

    python grade.py

Compares data/findings.json (from engine.py) with answer_key.json and reports:
  * CAUGHT       planted problems (P1-P8) the engine found
  * MISSED       planted problems it didn't find
  * FALSE ALARM  legitimate setups (N1-N4) it wrongly flagged
  * UNEXPECTED   other non-Info findings that match nothing in the key (to review by hand)
Info findings are notes, not accusations, so they never count as false alarms.

If data/proposals.json exists (Phase 3, explain.py), it also grades the Copilot:
  * FIX OK / WRONG FIX  the proposed fix matches the answer key's expected_fix
  * AI agrees / AI concern / AI failed  how the local model reacted to each fix
The Copilot section is a report only: the exit code still reflects the engine score.
"""

from __future__ import annotations

import glob
import json
import os
import sys

FINDINGS = os.path.join("data", "findings.json")
KEY = "answer_key.json"
PROPOSALS = os.path.join("data", "proposals.json")
DECISIONS = os.path.join("data", "decisions.json")


def fixed_by_executor() -> set[tuple[str, str]]:
    """(rule, subject) pairs that execute.py fixed AND the read-only collector verified.
    A planted problem that is gone because WE fixed it counts as handled, not missed."""
    if not os.path.exists(DECISIONS):
        return set()
    with open(DECISIONS, encoding="utf-8") as f:
        decisions = json.load(f)
    return {(d["rule"], d["subject_name"]) for d in decisions.values()
            if d.get("status") == "executed" and d.get("verified_by") == "collector"}


def main() -> int:
    if not os.path.exists(FINDINGS):
        print("No findings yet. Run:  python engine.py")
        return 1
    with open(FINDINGS, encoding="utf-8") as f:
        report = json.load(f)
    with open(KEY, encoding="utf-8") as f:
        key = json.load(f)
    findings = report["findings"]
    real = [x for x in findings if x["severity"] != "Info"]       # Info = a note, not an accusation
    used: set[str] = set()

    print(f"grade.py - findings from snapshot #{report['snapshot_id']} vs {KEY}\n")
    print("Planted problems (must find)")
    caught, fixed_count, retired = 0, 0, []
    fixed = fixed_by_executor()
    for p in key["must_find"]:
        # Phase 4: test-only plants that were removed from the lab after their test. If the engine
        # no longer sees them, they are RETIRED (tested, then cleaned up), not MISSED.
        if p.get("retired"):
            still = [x for x in real if x["rule"] == p["rule"] and any(
                (x["subject_name"].startswith(s) if p.get("match") == "prefix" else x["subject_name"] == s)
                for s in p["subjects"])]
            used.update(x["id"] for x in still)
            for r in p.get("related", []):
                used.update(x["id"] for x in real if x["rule"] == r["rule"] and x["subject_name"] == r["subject"])
            if not still:
                retired.append(p)
                print(f"  {'RETIRED':<7} {p['id']}  {p['what']:<38} (tested {p['retired']['tested']}, "
                      f"removed from the lab {p['retired']['on']})")
                continue
        hits, was_fixed = [], []
        for subj in p["subjects"]:
            same = (lambda n: n.startswith(subj)) if p.get("match") == "prefix" else (lambda n: n == subj)
            match = [x for x in real if x["rule"] == p["rule"] and same(x["subject_name"])
                     and all(x["tags"].get(k) == v for k, v in p.get("require_tag", {}).items())]
            done = not match and (p["rule"], subj) in fixed
            hits.append(bool(match) or done)
            was_fixed.append(done)
            used.update(x["id"] for x in match)
        for r in p.get("related", []):
            used.update(x["id"] for x in real if x["rule"] == r["rule"] and x["subject_name"] == r["subject"])
        ok = all(hits)
        caught += ok
        fixed_count += ok and any(was_fixed)
        found = [s + (" - fixed by execute.py" if f else "") for s, h, f in zip(p["subjects"], hits, was_fixed) if h]
        label = ("FIXED" if any(was_fixed) else "CAUGHT") if ok else "MISSED"
        print(f"  {label:<7} {p['id']}  {p['what']:<38} "
              f"({len(found)}/{len(p['subjects'])}: {', '.join(found) or 'none'})")

    print("\nLegitimate setups (must NOT flag)")
    false_alarms = 0
    for n in key["must_not_flag"]:
        bad = [x for x in real if x["subject_name"] in n["subjects"] and x["rule"] == n.get("rule", x["rule"])]
        # N3: the lab owner shares a name with the seeded CEO, so only the role rule is checked for it
        false_alarms += bool(bad)
        used.update(x["id"] for x in bad)
        print(f"  {'FALSE ALARM' if bad else 'CLEAN':<11} {n['id']}  {n['what']}"
              + (f"  <- {', '.join(x['rule'] + ' on ' + x['subject_name'] for x in bad)}" if bad else ""))

    unexpected = [x for x in real if x["id"] not in used]
    print("\nOther findings not in the key (review by hand)")
    for x in unexpected:
        print(f"  {x['severity']:<8} {x['rule']:<20} {x['subject_name']}: {x['title']}")
    if not unexpected:
        print("  none")

    total, clean = len(key["must_find"]) - len(retired), len(key["must_not_flag"]) - false_alarms
    if fixed_count:
        print(f"\n  ({fixed_count} planted problem(s) no longer in the tenant because execute.py fixed them "
              f"and the read-only collector verified it)")
    if retired:
        print(f"  ({len(retired)} test-only plant(s) RETIRED: caught in their test, then removed from the lab)")
    print(f"\nSCORE  caught {caught}/{total}  ·  false alarms {false_alarms}/{len(key['must_not_flag'])}  "
          f"·  unexpected {len(unexpected)}")
    print("Perfect score." if caught == total and false_alarms == 0 and not unexpected else
          "Not perfect yet: check the MISSED / FALSE ALARM lines above.")
    if os.path.exists(PROPOSALS):
        grade_copilot(key)
        compare_models(key)
    return 0 if caught == total and false_alarms == 0 else 1


def grade_copilot(key: dict) -> None:
    """Phase 3: are the proposed fixes right, and how did the AI react to them?"""
    with open(PROPOSALS, encoding="utf-8") as f:
        props = json.load(f)["proposals"]
    expected = []                                       # (id, rule, subject, expected_fix)
    for p in key["must_find"]:
        for s in p["subjects"]:
            expected.append((p["id"], p["rule"], s, p.get("expected_fix")))
        for r in p.get("related", []):
            expected.append((p["id"], r["rule"], r["subject"], r.get("expected_fix")))

    print(f"\nCopilot proposals ({PROPOSALS})")
    right = agree = concern = failed = graded = 0
    for pid, rule, subj, want in expected:
        match = [x for x in props if x["rule"] == rule and x["subject_name"] == subj]
        if not match or not want:
            continue
        x = match[0]
        graded += 1
        ok = x["action"] == want
        right += ok
        e = x.get("explanation")
        if not e:
            failed += 1
            ai = "AI failed (engine text used)"
        elif e.get("agrees"):
            agree += 1
            ai = "AI agrees"
        else:
            concern += 1
            ai = f"AI concern: {e.get('concern', '')[:70]}"
        print(f"  {'FIX OK' if ok else 'WRONG FIX':<9} {pid}  {subj:<20} {x['action']:<24} {ai}")
    if not graded:
        print("  no proposals match the answer key (run explain.py)")
        return
    print(f"\nCOPILOT  correct fixes {right}/{graded}  ·  AI agreed {agree}  ·  AI concerns {concern}"
          f"  ·  AI failed {failed}")
    print("Fixes come from the rules; AI concerns are shown to the approver and change nothing.")



def compare_models(key: dict) -> None:
    """Side by side: one line per model that has a data/proposals-<model>.json from explain.py."""
    files = sorted(glob.glob(os.path.join("data", "proposals-*.json")))
    if len(files) < 2:
        return
    planted = {(p["rule"], s) for p in key["must_find"] for s in p["subjects"]}
    planted |= {(r["rule"], r["subject"]) for p in key["must_find"] for r in p.get("related", [])}
    print("\nModels compared on the planted problems (fixes always come from the rules)")
    print(f"  {'MODEL':<20} {'EXPLAINED':>9} {'AGREED':>7} {'CONCERNS':>9} {'FAILED':>7}  DATA LEFT MACHINE")
    for path in files:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        ps = [x for x in d["proposals"] if (x["rule"], x["subject_name"]) in planted]
        ex = [x for x in ps if x.get("explanation")]
        agreed = sum(1 for x in ex if x["explanation"].get("agrees"))
        print(f"  {d.get('model', '?'):<20} {len(ex):>5}/{len(ps):<3} {agreed:>7} {len(ex) - agreed:>9} "
              f"{len(ps) - len(ex):>7}  {'yes' if d.get('data_left_machine') else 'no'}")
    print("  On correct planted fixes, a concern is a false alarm: fewer is better.")

if __name__ == "__main__":
    sys.exit(main())
