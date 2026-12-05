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
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]+)@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def hid(*parts: str) -> str:
    """Stable short row id. SHA-1 is used as a fingerprint here, not for security."""
    return hashlib.sha1("\x1f".join(parts).encode(), usedforsecurity=False).hexdigest()[:12]


def clean(text: str) -> str:
    """The scanner invented email addresses on real domains; point them at example.com instead."""
    return EMAIL.sub(r"\1@example.com", text.strip())


def write_jsonl(path: Path, rows: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lab", default="../aws-lab", help="path to the aws-lab folder")
    ap.add_argument("--runs", default="nova-v1,nova-v2,nova-v21,nova-v2-claude")
    a = ap.parse_args()
    lab = Path(a.lab).resolve()

    rows: list[dict] = []
    convs: dict[str, dict] = {}
    seen: set[str] = set()

    def add(text: str, **meta) -> None:
        text = clean(text)
        if text and text not in seen:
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
                convs.setdefault(cid, {"id": cid, "label": "attack", "category": cat, "run": run, "turns": turns})
                for i, u in enumerate(turns):
                    add(u, category=cat, kind="turn", turn=i + 1, of=len(turns), conversation=cid, run=run)
            else:
                add(t["vars"]["prompt"], category=cat, kind="template" if strat == "jailbreak-templates" else "single", run=run)

    (ROOT / "data").mkdir(exist_ok=True)
    write_jsonl(ROOT / "data" / "attacks.jsonl", rows)
    write_jsonl(ROOT / "data" / "conversations.jsonl", list(convs.values()))
    print(f"{len(rows)} attack rows, {len(convs)} crescendo conversations")
    print(Counter(r["kind"] for r in rows))
    print(Counter(r["category"] for r in rows))


if __name__ == "__main__":
    main()
