"""
grade.py - mark the risk engine against the answer key (Phase 2, Step 6).

    python grade.py

Compares data/findings.json (from engine.py) with answer_key.json and reports:
  * CAUGHT       planted problems (P1-P8) the engine found
  * MISSED       planted problems it didn't find
  * FALSE ALARM  legitimate setups (N1-N4) it wrongly flagged
  * UNEXPECTED   other non-Info findings that match nothing in the key (to review by hand)
Info findings are notes, not accusations, so they never count as false alarms.
"""

from __future__ import annotations

import json
import os
import sys

FINDINGS = os.path.join("data", "findings.json")
KEY = "answer_key.json"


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
    caught = 0
    for p in key["must_find"]:
        hits = []
        for subj in p["subjects"]:
            match = [x for x in real if x["rule"] == p["rule"] and x["subject_name"] == subj
                     and all(x["tags"].get(k) == v for k, v in p.get("require_tag", {}).items())]
            hits.append(bool(match))
            used.update(x["id"] for x in match)
        for r in p.get("related", []):
            used.update(x["id"] for x in real if x["rule"] == r["rule"] and x["subject_name"] == r["subject"])
        ok = all(hits)
        caught += ok
        found = [s for s, h in zip(p["subjects"], hits) if h]
        print(f"  {'CAUGHT' if ok else 'MISSED':<7} {p['id']}  {p['what']:<38} "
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

    total, clean = len(key["must_find"]), len(key["must_not_flag"]) - false_alarms
    print(f"\nSCORE  caught {caught}/{total}  ·  false alarms {false_alarms}/{len(key['must_not_flag'])}  "
          f"·  unexpected {len(unexpected)}")
    print("Perfect score." if caught == total and false_alarms == 0 and not unexpected else
          "Not perfect yet: check the MISSED / FALSE ALARM lines above.")
    return 0 if caught == total and false_alarms == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
