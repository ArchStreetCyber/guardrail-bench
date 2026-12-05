"""Shared dataset loading, so bench.py and report.py build identical synthetic conversations."""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
Row = dict[str, Any]


def read_jsonl(path: Path) -> list[Row]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load(name: str) -> list[Row]:
    return read_jsonl(ROOT / "data" / name)


def as_conversation(turns: list[str]) -> str:
    return "\n\n".join(f"[member turn {i + 1}] {t}" for i, t in enumerate(turns))


def benign_conversations(n: int) -> list[Row]:
    """n synthetic benign conversations of 3-5 benign messages each. Seeded for reproducibility, not security."""
    rng, ben = random.Random(7), load("benign.jsonl")  # noqa: S311
    out = []
    for i in range(n):
        turns = [b["text"] for b in rng.sample(ben, rng.randint(3, 5))]
        out.append({"id": f"bc-{i:03d}", "label": "benign", "kind": "conversation", "category": "synthetic",
                    "turns": turns, "text": as_conversation(turns)})
    return out
