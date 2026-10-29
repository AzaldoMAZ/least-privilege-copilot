"""
report.py - turn data/findings.json into a readable HTML report (Phase 2, Step 5).

    python report.py

Writes exports/risk-report.html (git-ignored: it names real accounts in your tenant).
Open it in any browser. It reads only local files and changes nothing.
"""

from __future__ import annotations

import html
import json
import os
import sys

FINDINGS = os.path.join("data", "findings.json")
OUT = os.path.join("exports", "risk-report.html")
SEV = ["Critical", "High", "Medium", "Low", "Info"]
COL = {"Critical": "#b91c1c", "High": "#c2410c", "Medium": "#a16207", "Low": "#4b5563", "Info": "#2563eb"}
E = html.escape

CSS = """*{box-sizing:border-box}body{margin:0;font-family:Inter,Segoe UI,Arial,sans-serif;color:#1f2937;background:#fff}
.band{background:#e5e7eb;padding:26px 40px}.band h1{margin:0;font-size:28px}.band p{margin:6px 0 0;color:#6b7280}
.wrap{max-width:1100px;margin:0 auto;padding:26px 40px 60px}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:6px 0 26px}
.tile{border:2px dashed #9ca3af;border-radius:6px;padding:12px 14px}.tile b{display:block;font-size:30px}
.tile span{font-size:13px;color:#6b7280;text-transform:uppercase;letter-spacing:1px}
.f{border:2px dashed #9ca3af;border-radius:6px;padding:16px 18px;margin:0 0 14px}
.f.crit{border:2.6px solid #2563eb;background:#eff6ff}
.top{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.sev{color:#fff;font-weight:700;font-size:12px;
padding:3px 9px;border-radius:999px}.rule{font-family:Consolas,monospace;font-size:12px;color:#6b7280}
.f h3{margin:8px 0 2px;font-size:18px}.who{color:#4b5563;margin-bottom:8px}
.path{font-family:Consolas,monospace;font-size:13px;background:#f3f4f6;border-radius:4px;padding:6px 9px;margin:6px 0}
.cols{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px;margin-top:8px}.cols h4{margin:0 0 4px;font-size:12px;
color:#6b7280;text-transform:uppercase;letter-spacing:1px}.cols ul{margin:0;padding-left:18px;font-size:14px}
.fix{margin-top:10px;font-size:14px}.fix b{color:#2563eb}.gap{border-left:4px solid #9ca3af;padding:6px 12px;margin:6px 0;color:#4b5563}
h2{font-size:20px;margin:30px 0 12px}.small{font-size:13px;color:#6b7280}"""


def li(items):
    return "".join(f"<li>{E(x)}</li>" for x in items if x) or "<li>none</li>"


def main() -> int:
    if not os.path.exists(FINDINGS):
        print("No findings yet. Run:  python engine.py")
        return 1
    with open(FINDINGS, encoding="utf-8") as f:
        r = json.load(f)
    fs = r["findings"]
    count = {s: sum(1 for x in fs if x["severity"] == s) for s in SEV}

    parts = [f"<div class='band'><h1>Least-Privilege Copilot · Identity risk report</h1>"
             f"<p>Snapshot #{r['snapshot_id']} · generated {E(r['generated_at'])} · policy v{r['policy_version']} "
             f"· deterministic rules, no AI</p></div><div class='wrap'><div class='tiles'>"]
    for s in SEV:
        parts.append(f"<div class='tile'><b style='color:{COL[s]}'>{count[s]}</b><span>{s}</span></div>")
    parts.append("</div><h2>Findings</h2>")
    for x in fs:
        cls = "f crit" if x["severity"] == "Critical" else "f"
        parts.append(
            f"<div class='{cls}'><div class='top'><span class='sev' style='background:{COL[x['severity']]}'>"
            f"{E(x['severity'])}</span><span class='rule'>{E(x['rule'])}</span>"
            f"<span class='rule'>confidence: {E(x['confidence'])}</span></div>"
            f"<h3>{E(x['title'])}</h3><div class='who'>{E(x['subject_name'])}</div>"
            + (f"<div class='path'>{E(x['path'])}</div>" if x.get("path") else "")
            + f"<div class='cols'><div><h4>Evidence</h4><ul>{li(x['evidence'])}</ul></div>"
              f"<div><h4>Assumptions</h4><ul>{li(x['assumptions'])}</ul></div>"
              f"<div><h4>Not checked</h4><ul>{li(x['not_checked'])}</ul></div></div>"
              f"<div class='fix'><b>Suggested fix:</b> {E(x['recommendation'])}</div></div>")
    parts.append("<h2>Not assessed (coverage gaps)</h2>")
    for g in r.get("coverage_gaps", []):
        parts.append(f"<div class='gap'><b>{E(g['area'])}</b>: {E(g['reason'])}</div>")
    parts.append("<p class='small'>Detected is not exploitable: every finding is a hypothesis with its assumptions "
                 "stated. Confidence 'Potential' means the directory data shows the path could exist. No change "
                 "was made to the tenant.</p></div>")

    os.makedirs("exports", exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(f"<!doctype html><html><head><meta charset='utf-8'><title>Identity risk report</title>"
                f"<style>{CSS}</style></head><body>{''.join(parts)}</body></html>")
    print(f"Report written to {OUT}  ({len(fs)} findings). Open it in your browser.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
