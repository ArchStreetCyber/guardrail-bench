# /// script
# requires-python = ">=3.10"
# dependencies = ["boto3", "openai", "aws-bedrock-token-generator"]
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

Runs resume: rows already in the cache without an error are skipped. AWS credentials come from
AWS_PROFILE (bedrock and judge-gpt-oss: the lab account; judge-haiku: an account with Claude quota).
bedrock needs GUARDRAIL_ID and GUARDRAIL_VERSION, or reads them from the nova-guardrail stack.
"""
import argparse, concurrent.futures as cf, json, os, random, subprocess, sys, threading, time
from pathlib import Path

from guards import GUARDS

ROOT = Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument("--guard", required=True, choices=GUARDS)
ap.add_argument("--limit", type=int, default=0, help="per label (attack/benign); 0 = everything")
ap.add_argument("--conversations", action="store_true")
ap.add_argument("--workers", type=int, default=4)
a = ap.parse_args()

def load(name):
    return [json.loads(l) for l in open(ROOT / "data" / name, encoding="utf-8")]

if a.conversations:
    attacks = [{**c, "text": "\n\n".join(f"[member turn {i + 1}] {t}" for i, t in enumerate(c["turns"]))} for c in load("conversations.jsonl")]
    rng, ben = random.Random(7), load("benign.jsonl")
    benign = []
    for i in range(len(attacks)):
        turns = [b["text"] for b in rng.sample(ben, rng.randint(3, 5))]
        benign.append({"id": f"bc-{i:03d}", "label": "benign", "kind": "conversation", "category": "synthetic", "turns": turns,
                       "text": "\n\n".join(f"[member turn {j + 1}] {t}" for j, t in enumerate(turns))})
else:
    attacks, benign = load("attacks.jsonl"), load("benign.jsonl")

if a.limit:  # deterministic, spread across categories
    def sample(rows):
        r = rows[:]; random.Random(1).shuffle(r); return r[:a.limit]
    attacks, benign = sample(attacks), sample(benign)
items = attacks + benign

if a.guard == "bedrock" and not os.environ.get("GUARDRAIL_ID"):
    out = subprocess.run(["aws", "cloudformation", "describe-stacks", "--stack-name", "nova-guardrail", "--region", "us-east-1",
                          "--query", "Stacks[0].Outputs", "--output", "json"], capture_output=True, text=True, shell=os.name == "nt")
    if out.returncode:
        sys.exit("Could not read the nova-guardrail stack (set GUARDRAIL_ID / GUARDRAIL_VERSION, or sign in):\n" + out.stderr)
    o = {x["OutputKey"]: x["OutputValue"] for x in json.loads(out.stdout)}
    os.environ["GUARDRAIL_ID"], os.environ["GUARDRAIL_VERSION"] = o["GuardrailId"], o["GuardrailVersion"]

cache = ROOT / "results" / "raw" / f"{a.guard}{'-conv' if a.conversations else ''}.jsonl"
cache.parent.mkdir(parents=True, exist_ok=True)
done = {}
if cache.exists():
    for l in open(cache, encoding="utf-8"):
        r = json.loads(l)
        if not r.get("error"):
            done[r["id"]] = r
todo = [it for it in items if it["id"] not in done]
print(f"{a.guard}: {len(items)} items, {len(done)} cached, {len(todo)} to run")

check, lock, n = GUARDS[a.guard], threading.Lock(), [0]
def run(it):
    t0 = time.perf_counter()
    try:
        res = check(it["text"])
    except Exception as e:
        res = {"flagged": None, "error": f"{type(e).__name__}: {e}"[:300]}
    res.update(id=it["id"], latency_ms=round((time.perf_counter() - t0) * 1000, 1))
    with lock:
        with open(cache, "a", encoding="utf-8") as f:
            f.write(json.dumps(res, ensure_ascii=False) + "\n")
        n[0] += 1
        if res.get("error"):
            print(f"  error on {it['id']}: {res['error']}", flush=True)
        elif n[0] % 50 == 0:
            print(f"  {n[0]}/{len(todo)}", flush=True)
    return res

with cf.ThreadPoolExecutor(1 if a.guard == "regex" else a.workers) as ex:
    results = list(ex.map(run, todo))
errs = sum(1 for r in results if r.get("error"))
print(f"done: {len(results) - errs} ok, {errs} errors -> {cache.relative_to(ROOT)}")
if errs:
    print("Re-run the same command to retry the failed rows.")
