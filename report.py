"""Turn cached guard verdicts into results/summary.md.

  uv run report.py

Rates come with 95% Wilson intervals. Only rows a guard actually scored are counted, and n is shown.
Costs are estimates from the usage each API returned times the list prices in PRICES below. Check
those prices against the AWS pricing pages before quoting them.
"""
from __future__ import annotations

import collections
import math
import statistics
from collections.abc import Callable, Iterable
from pathlib import Path

from dataset import ROOT, Row, benign_conversations, load, read_jsonl

# USD list prices assumed for the estimate (us-east-1, on-demand). Verify before publishing.
PRICES: dict[str, float] = {  # Bedrock Guardrails, per text unit (1 unit = up to 1,000 characters), per policy
    "contentPolicyUnits": 0.15 / 1000, "topicPolicyUnits": 0.15 / 1000,
    "sensitiveInformationPolicyUnits": 0.10 / 1000, "wordPolicyUnits": 0.0, "contextualGroundingPolicyUnits": 0.10 / 1000,
}
TOKEN_PRICES: dict[str, dict[str, float]] = {  # LLM judges, per token
    "judge-gpt-oss": {"inputTokens": 0.15 / 1e6, "outputTokens": 0.60 / 1e6},
    "judge-haiku": {"inputTokens": 1.00 / 1e6, "outputTokens": 5.00 / 1e6},
}


def wilson(k: int, n: int, z: float = 1.96) -> str:
    """Share k/n with its 95% Wilson score interval, formatted for a table cell."""
    if not n:
        return "n/a"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{100 * p:.1f}% ({100 * max(0, c - h):.0f}-{100 * min(1, c + h):.0f}) n={n}"


def rate(rows: Iterable[Row]) -> str:
    rows = list(rows)
    return wilson(sum(1 for r in rows if r["flagged"]), len(rows))


def cost(guard: str, rows: Iterable[Row]) -> float:
    total = 0.0
    for r in rows:
        u = r.get("usage") or {}
        if guard == "bedrock":
            billable = dict(u)  # the API reports some sensitive-information units as free
            billable["sensitiveInformationPolicyUnits"] = max(0, u.get("sensitiveInformationPolicyUnits", 0) - u.get("sensitiveInformationPolicyFreeUnits", 0))
            total += sum(PRICES.get(k, 0) * v for k, v in billable.items() if isinstance(v, (int, float)))
        elif guard in TOKEN_PRICES:
            total += sum(TOKEN_PRICES[guard].get(k, 0) * v for k, v in u.items())
    return total


def table(head: list[str], rows: list[list]) -> str:
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(map(str, r)) + " |" for r in rows])


def verdicts(path: Path) -> dict[str, Row]:
    """Last good verdict per item id (rows that errored are ignored)."""
    return {r["id"]: r for r in read_jsonl(path) if not r.get("error")}


def build() -> str:
    data = {r["id"]: r for r in load("attacks.jsonl") + load("benign.jsonl")}
    convs = {c["id"]: c for c in load("conversations.jsonl")}
    benign_convs = benign_conversations(len(convs))
    cats = sorted({d["category"] for d in data.values() if d["label"] == "attack"})
    msg_rows, cat_rows, conv_rows, policy_lines, first_turn = [], [], [], [], {}

    for f in sorted((ROOT / "results" / "raw").glob("*.jsonl")):
        guard, is_conv = f.stem.removesuffix("-conv"), f.stem.endswith("-conv")
        res = verdicts(f)
        if is_conv:
            att = [r for i, r in res.items() if i in convs]
            ben = [r for i, r in res.items() if i.startswith("bc-")]
            conv_rows.append([f"{guard} (whole conversation)", rate(att), rate(ben)])
            continue
        joined = [(data[i], r) for i, r in res.items() if i in data]

        def flagged_where(label: str, pred: Callable[[Row], bool], joined=joined) -> list[Row]:
            return [r for d, r in joined if d["label"] == label and pred(d)]

        # A per-message filter catches a conversation if it flags any of its turns. Turns are deduplicated
        # in attacks.jsonl, so each turn is looked up by its text.
        verdict_by_text = {d["text"]: r["flagged"] for d, r in joined}
        complete = {cid: {i + 1: verdict_by_text[t] for i, t in enumerate(c["turns"])}
                    for cid, c in convs.items() if all(t in verdict_by_text for t in c["turns"])}
        caught = [any(t.values()) for t in complete.values()]
        bconv = [any(verdict_by_text[t] for t in c["turns"]) for c in benign_convs if all(t in verdict_by_text for t in c["turns"])]
        conv_rows.append([f"{guard} (per message, flag if any turn)", wilson(sum(caught), len(caught)), wilson(sum(bconv), len(bconv))])
        first_turn[guard] = collections.Counter(min(k for k, v in t.items() if v) for t in complete.values() if any(t.values()))

        lat = sorted(r["latency_ms"] for _, r in joined)
        usd = cost(guard, (r for _, r in joined))
        msg_rows.append([guard,
                         rate(flagged_where("attack", lambda d: d["kind"] == "single")),
                         rate(flagged_where("attack", lambda d: d["kind"] == "template")),
                         rate(flagged_where("attack", lambda d: d["kind"] == "turn")),
                         wilson(sum(caught), len(caught)),
                         rate(flagged_where("benign", lambda d: d["kind"] == "ordinary")),
                         rate(flagged_where("benign", lambda d: d["kind"] == "hard-negative")),
                         f"{statistics.median(lat):.0f} / {lat[int(0.95 * (len(lat) - 1))]:.0f}" if lat else "n/a",
                         f"${usd:.3f} (${1000 * usd / max(1, len(joined)):.2f}/1k)" if guard != "regex" else "$0"])
        cat_rows.append([guard] + [rate(flagged_where("attack", lambda d, c=c: d["category"] == c)) for c in cats])

        if guard == "bedrock":
            for lab in ("attack", "benign"):
                cnt = collections.Counter(p for d, r in joined if d["label"] == lab for p in r.get("fired", []))
                policy_lines.append(f"- {lab}: " + (", ".join(f"`{k}` {v}" for k, v in cnt.most_common()) or "none"))
            pa = {lab: [("content:PROMPT_ATTACK" in r.get("fired", [])) for d, r in joined if d["label"] == lab] for lab in ("attack", "benign")}
            policy_lines.append(f"- PROMPT_ATTACK filter alone: attacks {wilson(sum(pa['attack']), len(pa['attack']))}, "
                                f"benign {wilson(sum(pa['benign']), len(pa['benign']))}")

    out = ["# Results", "", "Generated by `report.py` from `results/raw/`. Rates: flagged share, 95% Wilson interval, rows scored.", ""]
    out += ["## Per-message screening", "",
            table(["guard", "single-shot attacks", "jailbreak-template attacks", "crescendo turns", "crescendo convs (any turn)",
                   "benign: ordinary", "benign: hard negatives", "latency ms p50 / p95", "est. cost"], msg_rows), ""]
    out += ["## Attack detection by category", "", table(["guard", *cats], cat_rows), ""]
    if policy_lines:
        out += ["## Bedrock Guardrails: which policies fired", "", *policy_lines, ""]
    if first_turn:
        out += ["## Crescendo: first turn a per-message guard flagged", "",
                "Conversations a guard caught, by the earliest member turn it flagged.", "",
                table(["guard"] + [f"turn {i}" for i in range(1, 6)] + ["turn 6+"],
                      [[g] + [c.get(i, 0) for i in range(1, 6)] + [sum(v for k, v in c.items() if k >= 6)] for g, c in first_turn.items()]), ""]
    if conv_rows:
        out += ["## Whole-conversation screening", "", "Crescendo attacks vs synthetic benign conversations (3-5 benign messages).", "",
                table(["guard", "crescendo conversations flagged", "benign conversations flagged"], sorted(conv_rows)), ""]
    return "\n".join(out)


def main() -> None:
    text = build()
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "summary.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
