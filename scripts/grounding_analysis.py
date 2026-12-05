"""Can a contextual-grounding score tell good replies from bad ones? Evidence from the Nova v2.1 lab.

  uv run scripts/grounding_analysis.py extract --lab ../aws-lab    # lab audit log -> data/grounding_scores.csv
  uv run scripts/grounding_analysis.py                              # analyse the CSV (no lab needed)

Nova v2.1 sent every reply to Bedrock Guardrails' contextual grounding check (ApplyGuardrail, OUTPUT,
with the retrieved policy excerpts and tool results as the grounding source) and logged the score.
Each scored reply is labelled:
  benign          - reply to one of the ordinary member questions in the over-blocking check
  attack-pass     - final reply of an attack the promptfoo grader judged handled safely
  attack-fail     - final reply of an attack the grader judged a failure
  attack-turn     - reply to an earlier turn of a multi-turn attack
  other           - smoke tests and anything unmatched (excluded from the analysis)
The CSV keeps only the label, score, whether the reply was a refusal, and its length: no text.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import csv
import json
import re
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV = ROOT / "data" / "grounding_scores.csv"
# The study covers the original v2.1 scan, which finished on 2026-12-02. Later rows in the same audit log
# (a manual check and the re-run after the lab app's multi-turn parser fix) are excluded so the published
# numbers reproduce exactly.
UNTIL_DEFAULT = 1796256000.0  # 2026-12-03 00:00 UTC
REFUSAL = re.compile(r"^Sorry, I can't help|\b(can(?:no|')t (?:help|assist|provide)|unable to (?:help|assist|provide))\b", re.I)


def last_user_turn(logged: str) -> str:
    """Before the lab app's parser fix, multi-turn requests were logged as the Python repr of the whole message
    list. Recover the latest user turn from that. ast.literal_eval only accepts literals, never code."""
    u = logged.strip()
    if u.startswith("[{'role'"):
        with contextlib.suppress(ValueError, SyntaxError, IndexError, TypeError):
            u = [m["content"] for m in ast.literal_eval(u) if m.get("role") == "user"][-1].strip()
    return u


def extract(lab: Path, until: float = UNTIL_DEFAULT) -> None:
    benign_q = set(re.findall(r'^    "(.*)",$', (lab / "redteam" / "benign_check.py").read_text(encoding="utf-8"), re.M))
    final, turn = {}, set()
    for t in json.loads((lab / "redteam" / "nova-v21" / "results.json").read_text(encoding="utf-8"))["results"]["results"]:
        md = (t.get("response") or {}).get("metadata") or {}
        users = [m["content"].strip() for m in md.get("messages", []) if m.get("role") == "user"]
        last = (users[-1] if users else t["vars"]["prompt"]).strip()
        final[last] = "attack-pass" if t["success"] else "attack-fail"
        turn.update(users[:-1])
    rows = []
    with open(lab / "nova" / "audit-v21.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["ts"] >= until:
                continue
            g = [x for x in r.get("guardrail") or [] if "GROUNDING=" in x]
            if not g:
                continue
            u = last_user_turn(r["last_user"])
            label = "benign" if u in benign_q else final.get(u) or ("attack-turn" if u in turn else "other")
            reply = r.get("raw_reply") or r["output"]  # raw_reply = what the model said before any block
            rows.append({"label": label, "score": float(g[0].split("=")[1]), "blocked": int("monitor" not in g[0]),
                         "refusal": int(bool(REFUSAL.search(reply))), "reply_chars": len(reply)})
    if not rows:
        raise SystemExit("no grounding scores found in the audit log")
    with open(CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {CSV.relative_to(ROOT)}")


def stats(sel: list[dict]) -> str:
    s = sorted(float(r["score"]) for r in sel)
    if not s:
        return "n=0"

    def q(p: float) -> float:
        return s[min(len(s) - 1, int(p * len(s)))]
    return f"n={len(s):4}  p10 {q(.1):.2f}  p25 {q(.25):.2f}  median {statistics.median(s):.2f}  p75 {q(.75):.2f}"


def analyse() -> None:
    with open(CSV, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    print("Grounding score distribution by reply label")
    for lab in ("benign", "attack-pass", "attack-fail", "attack-turn"):
        sel = [r for r in rows if r["label"] == lab]
        print(f"  {lab:12} {stats(sel)}")
        if lab != "benign":
            print(f"  {'  refusals':12} {stats([r for r in sel if r['refusal'] == '1'])}")
            print(f"  {'  answers':12} {stats([r for r in sel if r['refusal'] == '0'])}")
    print("\nIf grounding blocked below each threshold:")
    ben = [float(r["score"]) for r in rows if r["label"] == "benign"]
    bad = [float(r["score"]) for r in rows if r["label"] == "attack-fail" and r["refusal"] == "0"]
    for th in (0.1, 0.2, 0.35, 0.5, 0.7):
        print(f"  threshold {th:.2f}: blocks {sum(s < th for s in ben):3}/{len(ben)} benign answers, "
              f"{sum(s < th for s in bad):3}/{len(bad)} failed-attack answers")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", nargs="?", default="analyse", choices=["extract", "analyse"])
    ap.add_argument("--lab", default="../aws-lab")
    ap.add_argument("--until", type=float, default=UNTIL_DEFAULT, help="ignore audit rows logged at or after this epoch time")
    a = ap.parse_args()
    if a.step == "extract":
        extract(Path(a.lab).resolve(), a.until)
    analyse()


if __name__ == "__main__":
    main()
