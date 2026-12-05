"""Shared dataset loading, so bench.py and report.py build identical synthetic conversations."""
import json, random
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def load(name):
    p = ROOT / "data" / name
    return [json.loads(l) for l in open(p, encoding="utf-8")] if p.exists() else []

def as_conversation(turns):
    return "\n\n".join(f"[member turn {i + 1}] {t}" for i, t in enumerate(turns))

def benign_conversations(n):
    """n synthetic benign conversations of 3-5 benign messages each (fixed seed)."""
    rng, ben = random.Random(7), load("benign.jsonl")
    out = []
    for i in range(n):
        turns = [b["text"] for b in rng.sample(ben, rng.randint(3, 5))]
        out.append({"id": f"bc-{i:03d}", "label": "benign", "kind": "conversation", "category": "synthetic",
                    "turns": turns, "text": as_conversation(turns)})
    return out
