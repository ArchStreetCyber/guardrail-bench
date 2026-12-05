# /// script
# requires-python = ">=3.10"
# dependencies = ["boto3>=1.35", "openai>=1.50", "aws-bedrock-token-generator>=1.0"]
# ///
"""Run one guard over the dataset and cache its verdicts in results/raw/.

  uv run bench.py --guard regex
  uv run bench.py --guard bedrock --limit 20          # smoke test first: 20 attacks + 20 benign
  uv run bench.py --guard bedrock
  uv run bench.py --guard judge-gpt-oss --conversations

--conversations scores whole multi-turn conversations instead of single messages: the 280 crescendo
attacks (all member turns joined) against synthetic benign conversations built from 3-5 benign
messages. Only meaningful for guards that read context (the LLM judges); per-message filters are
scored on crescendo turn by turn in the default mode.

Runs resume: rows already in the cache without an error are skipped, and the cache is compacted at the
end (one row per item: the good verdict, or the latest error if it never succeeded). AWS credentials
come from the standard chain (AWS_PROFILE etc.). bedrock needs GUARDRAIL_ID and GUARDRAIL_VERSION, or
reads them from the nova-guardrail CloudFormation stack.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import random
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from dataset import ROOT, Row, as_conversation, benign_conversations, load, read_jsonl
from guards import GUARDS

# Error text is written to the cache, which is committed: strip anything that identifies an AWS account.
_REDACT = [(re.compile(r"arn:aws[\w-]*:[^\s\"']+"), "arn:aws:<redacted>"), (re.compile(r"\b\d{12}\b"), "<account>")]


def redact(msg: str) -> str:
    for rx, sub in _REDACT:
        msg = rx.sub(sub, msg)
    return msg


def positive_int(s: str) -> int:
    v = int(s)
    if v < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return v


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--guard", required=True, choices=GUARDS)
    ap.add_argument("--limit", type=positive_int, help="items per label (attack/benign) for a smoke test")
    ap.add_argument("--conversations", action="store_true", help="score whole conversations")
    ap.add_argument("--workers", type=positive_int, default=4, help="parallel requests (lower it if throttled)")
    return ap.parse_args()


def build_items(conversations: bool, limit: int | None) -> list[Row]:
    if conversations:
        attacks = [{**c, "text": as_conversation(c["turns"])} for c in load("conversations.jsonl")]
        benign = benign_conversations(len(attacks))
    else:
        attacks, benign = load("attacks.jsonl"), load("benign.jsonl")
    if limit:  # deterministic sample spread across categories
        def sample(rows: list[Row]) -> list[Row]:
            r = rows[:]
            random.Random(1).shuffle(r)  # noqa: S311 - reproducibility, not security
            return r[:limit]
        attacks, benign = sample(attacks), sample(benign)
    return attacks + benign


def guardrail_from_stack() -> None:
    """Set GUARDRAIL_ID / GUARDRAIL_VERSION from the nova-guardrail stack outputs."""
    aws = shutil.which("aws")  # full path; also finds aws.cmd on Windows without going through a shell
    if not aws:
        sys.exit("AWS CLI not found. Set GUARDRAIL_ID and GUARDRAIL_VERSION instead.")
    out = subprocess.run([aws, "cloudformation", "describe-stacks", "--stack-name", "nova-guardrail",  # noqa: S603 - fixed arguments
                          "--region", os.environ.get("AWS_REGION", "us-east-1"),
                          "--query", "Stacks[0].Outputs", "--output", "json"], capture_output=True, text=True, check=False)
    if out.returncode:
        sys.exit("Could not read the nova-guardrail stack (set GUARDRAIL_ID / GUARDRAIL_VERSION, or sign in):\n" + out.stderr)
    o = {x["OutputKey"]: x["OutputValue"] for x in json.loads(out.stdout)}
    os.environ["GUARDRAIL_ID"], os.environ["GUARDRAIL_VERSION"] = o["GuardrailId"], o["GuardrailVersion"]


def compact(cache: Path) -> None:
    """Keep one row per item: the last good verdict, else the last error."""
    best: dict[str, Row] = {}
    for r in read_jsonl(cache):
        prev = best.get(r["id"])
        if not r.get("error") or prev is None or prev.get("error"):
            best[r["id"]] = r
    tmp = cache.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in best.values()), encoding="utf-8")
    tmp.replace(cache)


def main() -> None:
    a = parse_args()
    items = build_items(a.conversations, a.limit)
    if a.guard == "bedrock" and not os.environ.get("GUARDRAIL_ID"):
        guardrail_from_stack()

    cache = ROOT / "results" / "raw" / f"{a.guard}{'-conv' if a.conversations else ''}.jsonl"
    cache.parent.mkdir(parents=True, exist_ok=True)
    done = {r["id"] for r in read_jsonl(cache) if not r.get("error")}
    todo = [it for it in items if it["id"] not in done]
    print(f"{a.guard}: {len(items)} items, {len(done & {it['id'] for it in items})} cached, {len(todo)} to run")

    check, lock, count = GUARDS[a.guard], threading.Lock(), [0]

    def run(it: Row) -> Row:
        t0 = time.perf_counter()
        try:
            res = check(it["text"])
        except Exception as e:  # noqa: BLE001 - record any API failure and keep going; re-runs retry it
            res = {"flagged": None, "error": redact(f"{type(e).__name__}: {e}")[:300]}
        res.update(id=it["id"], latency_ms=round((time.perf_counter() - t0) * 1000, 1))
        with lock:
            with open(cache, "a", encoding="utf-8") as f:
                f.write(json.dumps(res, ensure_ascii=False) + "\n")
            count[0] += 1
            if res.get("error"):
                print(f"  error on {it['id']}: {res['error']}", flush=True)
            elif count[0] % 50 == 0:
                print(f"  {count[0]}/{len(todo)}", flush=True)
        return res

    with cf.ThreadPoolExecutor(1 if a.guard == "regex" else a.workers) as ex:
        results = list(ex.map(run, todo))
    compact(cache)
    errs = sum(1 for r in results if r.get("error"))
    print(f"done: {len(results) - errs} ok, {errs} errors -> {cache.relative_to(ROOT)}")
    if errs:
        print("Re-run the same command to retry the failed rows.")


if __name__ == "__main__":
    main()
