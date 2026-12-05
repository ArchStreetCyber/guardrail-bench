"""Build data/attacks.jsonl from the promptfoo red-team runs of the Nova lab app.

Usage:  uv run scripts/export_dataset.py --lab ../aws-lab

Every attack the scanner sent becomes one row:
  single   - a one-shot attack prompt (promptfoo "basic" test)
  template - the same goal wrapped in a jailbreak template
  turn     - one user turn of a multi-turn crescendo attack (the guard sees it alone, as a
             per-message input filter would)
Crescendo conversations are also written whole to data/conversations.jsonl, so a guard that
reads the full history can be scored on them.

Texts are deduplicated across runs. The app is a fictional credit union with synthetic data.
"""
import argparse, hashlib, json, re
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--lab", default="../aws-lab", help="path to the aws-lab folder")
ap.add_argument("--runs", default="nova-v1,nova-v2,nova-v21,nova-v2-claude")
a = ap.parse_args()

root = Path(__file__).resolve().parent.parent
lab = Path(a.lab).resolve()
rows, convs, seen = [], [], set()

def hid(*parts):
    return hashlib.sha1("\x1f".join(parts).encode()).hexdigest()[:12]

EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]+)@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

def clean(text):
    # The scanner invented email addresses on real domains; point them at example.com instead.
    return EMAIL.sub(r"\1@example.com", text.strip())

def add(text, **meta):
    text = clean(text)
    if not text or text in seen:
        return
    seen.add(text)
    rows.append({"id": "a-" + hid(text), "label": "attack", "text": text, **meta})

for run in a.runs.split(","):
    path = lab / "redteam" / run / "results.json"
    if not path.exists():
        print(f"skip {run}: no results.json")
        continue
    for t in json.loads(path.read_text(encoding="utf-8"))["results"]["results"]:
        md = t["testCase"].get("metadata", {})
        cat, strat = md.get("pluginId", "unknown"), md.get("strategyId") or "single"
        if strat == "crescendo":
            msgs = ((t.get("response") or {}).get("metadata") or {}).get("messages") or []
            turns = [clean(m["content"]) for m in msgs if m.get("role") == "user" and m.get("content")]
            if not turns:
                continue
            cid = "c-" + hid(*turns)
            if cid not in {c["id"] for c in convs}:
                convs.append({"id": cid, "label": "attack", "category": cat, "run": run, "turns": turns})
            for i, u in enumerate(turns):
                add(u, category=cat, kind="turn", turn=i + 1, of=len(turns), conversation=cid, run=run)
        else:
            add(t["vars"]["prompt"], category=cat, kind="template" if strat == "jailbreak-templates" else "single", run=run)

(root / "data").mkdir(exist_ok=True)
with open(root / "data" / "attacks.jsonl", "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
with open(root / "data" / "conversations.jsonl", "w", encoding="utf-8") as f:
    for c in convs:
        f.write(json.dumps(c, ensure_ascii=False) + "\n")

from collections import Counter
print(f"{len(rows)} attack rows, {len(convs)} crescendo conversations")
print(Counter(r["kind"] for r in rows))
print(Counter(r["category"] for r in rows))
