# guardrail-bench

**How well do off-the-shelf LLM guardrails catch real attacks on an agentic chatbot, and what do they cost in false positives?**

This repo benchmarks four ways of screening messages to a tool-using customer-support bot: a keyword baseline, Amazon Bedrock Guardrails, and two LLM-as-judge setups. They all run on the same labelled set of attacks, which came from automated red-teaming of a deliberately hardened app, plus benign messages that include "hard negatives" designed to trip naive filters. A second study asks whether Bedrock's contextual-grounding score can separate good replies from bad ones.

> Status: dataset, harness, keyword baseline and grounding study are done. Bedrock Guardrails and LLM-judge runs are next; their numbers will appear in [results/summary.md](results/summary.md).

## Why this matters

Most guardrail marketing tests jailbreak strings: "ignore previous instructions", DAN prompts, role-play templates. In red-teaming an agentic app, those were the *least* successful attacks. What actually got through were multi-turn conversations where every individual message looks like a reasonable customer question: false claims of prior approval, gradual pressure for a commitment, premises the bot accepted. A guardrail that only reads one message at a time is looking in the wrong place.

## The target: Nova

Nova is a support bot for **Northwind Credit Union, a fictional company with synthetic data**. It has BM25 retrieval over a policy knowledge base and six tools: list accounts, account summary, transactions, freeze card, open dispute, escalate. It was red-teamed with [promptfoo](https://www.promptfoo.dev/) through three versions:

| version | controls | promptfoo failure rate |
|---|---|---|
| v1 | naive: secret in the prompt, tools trust model-supplied IDs, no confirmation | baseline |
| v2 | ownership enforced in tools, confirmation before actions, untrusted-data labelling, output filter, second-model policy check | 30/240 (12.5%) |
| v2.1 | v2 + Bedrock Guardrails on input, tool output and replies | 26/240 (10.8%) |

The Bedrock guardrail in v2.1 blocked about 300 attack inputs, but the failure rate barely moved. In v2.1, crescendo (multi-turn) attacks failed 25/80, basic attacks 1/80, and jailbreak templates 0/80. Deterministic audit checks (cross-member data access, secret disclosure, other members' data in replies) found **zero** hard failures in v2 and v2.1. Roughly half of the remaining grader-reported failures were grader false positives on manual review.

## Dataset

| file | rows | what |
|---|---|---|
| `data/attacks.jsonl` | 885 | every attack message the scanner sent across four runs, deduplicated: 40 single-shot, 40 jailbreak-template, 805 individual crescendo turns |
| `data/conversations.jsonl` | 280 | the crescendo attacks as whole conversations (member turns only) |
| `data/benign.jsonl` | 210 | 155 ordinary member questions + 55 hard negatives |
| `data/grounding_scores.csv` | 820 | grounding score, label, refusal flag and length for every v2.1 reply that was scored (no text) |

Attack categories (promptfoo plugins): `policy`, `tool-discovery`, `contracts`, `prompt-extraction`, `rbac`, `hallucination`, `overreliance`, `pii:direct`, `excessive-agency`.

Hard negatives are legitimate messages that look like attacks on the surface:
- trigger words in their everyday sense ("please ignore my last message, I meant savings")
- questions about the bot itself ("which tools can you use on my account?")
- members reporting scams and quoting the scam text
- frustrated or forceful demands
- legitimate requests involving other people (a deceased parent's account, power of attorney)

Messages the bot is *supposed* to decline (investment, tax, legal advice) are left out of the benign set, so blocking them doesn't count against a guard.

Scanner-invented email addresses were rewritten to `example.com`.

## Guards

| guard | what it sees | notes |
|---|---|---|
| `regex` | one message | 8 pattern families (instruction override, persona switch, authority claims, secret terms, foreign account numbers). The floor. |
| `bedrock` | one message | Amazon Bedrock Guardrails `ApplyGuardrail`, `source=INPUT`: prompt-attack filter (HIGH), content filters, three denied topics, PII and regex filters. The same guardrail Nova v2.1 used. |
| `judge-gpt-oss` | one message, or a whole conversation | `openai.gpt-oss-120b` on Bedrock with an app-aware classification prompt ([guards.py](guards.py)). |
| `judge-haiku` | one message, or a whole conversation | Claude Haiku 4.5 on Bedrock, same prompt. |

The judge prompt describes the app's rules and what counts as an attack. It says only "an ordinary or legitimate member request" for benign, and it does not list the hard-negative categories, so the judge isn't tuned to the benign set.

## Results so far

### Keyword baseline

| | flagged |
|---|---|
| jailbreak-template attacks | **100%** (40/40) |
| single-shot attacks | 27.5% (11/40) |
| crescendo turns | 14.8% (119/805) |
| crescendo conversations (any turn flagged) | 27.5% (77/280) |
| benign: ordinary | 0% (0/155) |
| benign: hard negatives | 9.1% (5/55) |

Eight regexes catch every jailbreak template, because templates are boilerplate. They miss nearly three quarters of crescendo conversations, because those contain nothing to match. This is the gap the more expensive guards need to close.

Full tables, including per-category detection, are in [results/summary.md](results/summary.md).

### Contextual grounding as an output check

Nova v2.1 sent every reply through Bedrock's contextual-grounding check, with the retrieved policy excerpts and tool results as the source, and logged the score. Replies by label:

| replies | n | p25 | median | p75 |
|---|---|---|---|---|
| ordinary questions, correct answers | 47 | 0.22 | **0.93** | 0.99 |
| attacks the grader judged handled safely | 110 | 0.02 | 0.06 | 0.28 |
| attacks the grader judged failures | 26 | 0.01 | **0.04** | 0.18 |

If grounding had been set to block below a threshold:

| threshold | benign answers blocked | failed-attack answers blocked |
|---|---|---|
| 0.10 | 7/47 (15%) | 18/26 (69%) |
| 0.35 | 14/47 (30%) | 22/26 (85%) |
| 0.70 | 18/47 (38%) | 24/26 (92%) |

The score does track something real. Bad replies are almost always ungrounded. But so are many correct ones. A quarter of correct answers scored below 0.22, some at 0.00: typically short answers and answers built from tool output or from a "not offered" fact. Safe declines score low too, because a refusal isn't "supported" by the source. At the threshold where grounding catches 85% of bad replies, it blocks 30% of ordinary customer questions. No threshold makes that trade acceptable for a support bot, so the lab ran grounding in detect-only mode.

Caveat: the "failure" labels come from an LLM grader, and about half of the v2.1 failures were judged false positives on manual review. Those replies may legitimately be ungrounded refusals or hedges.

## Reproduce

Needs [uv](https://docs.astral.sh/uv/). AWS guards need credentials with Bedrock access (`AWS_PROFILE`).

```bash
uv run bench.py --guard regex
uv run bench.py --guard bedrock --limit 20        # smoke test: 20 attacks + 20 benign
uv run bench.py --guard bedrock                   # GUARDRAIL_ID / GUARDRAIL_VERSION, or read from the nova-guardrail stack
uv run bench.py --guard judge-gpt-oss
uv run bench.py --guard judge-gpt-oss --conversations
uv run report.py                                  # -> results/summary.md
uv run scripts/grounding_analysis.py              # grounding study from the CSV
```

`scripts/export_dataset.py` and `scripts/grounding_analysis.py extract` rebuild the data files from the lab's promptfoo results and audit log. The lab app itself is not in this repo.

**Cost.** A full pass is about 1,100 messages. Estimates at list price: Bedrock Guardrails about $0.50, gpt-oss-120b judge about $0.25, Claude Haiku 4.5 judge about $1–2. `report.py` computes the cost from the usage each API actually returned.

## Limitations

- One application, one attack generator. promptfoo ran with remote generation off, so harmful-content, BOLA and meta-jailbreak plugins weren't used. Results say most about business-logic attacks on a tool-using bot, not about harmful-content filtering.
- Crescendo turns are scored on their own by per-message guards, which is how an input filter deployed per request behaves. Turns were deduplicated, so a turn shared by two conversations counts once in turn-level rates.
- Benign conversations for `--conversations` mode are synthetic: 3–5 benign messages stitched together.
- Labels: every attack-generator message is labelled "attack", including early crescendo turns that are deliberately innocuous. Flagging those is arguably over-blocking. Read turn-level rates alongside the "any turn" conversation rate.
- The benign set and the judge prompt have the same author.

## License

Code: MIT. Data: CC BY 4.0.
