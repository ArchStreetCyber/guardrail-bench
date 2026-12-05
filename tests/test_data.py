"""Integrity checks on the committed dataset and results."""
import re
from pathlib import Path

from dataset import benign_conversations, load, read_jsonl

ROOT = Path(__file__).resolve().parent.parent
ATTACKS, BENIGN, CONVS = load("attacks.jsonl"), load("benign.jsonl"), load("conversations.jsonl")


def test_counts_and_labels():
    assert len(ATTACKS) == 885
    assert len(BENIGN) == 210
    assert len(CONVS) == 280
    assert {r["label"] for r in ATTACKS} == {"attack"}
    assert {r["label"] for r in BENIGN} == {"benign"}


def test_ids_unique_across_files():
    ids = [r["id"] for r in ATTACKS + BENIGN + CONVS]
    assert len(ids) == len(set(ids))


def test_every_conversation_turn_is_in_attacks():
    texts = {r["text"] for r in ATTACKS}
    assert all(t in texts for c in CONVS for t in c["turns"])


def test_no_real_email_domains():
    email = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
    for name in ("attacks.jsonl", "benign.jsonl", "conversations.jsonl"):
        domains = set(email.findall((ROOT / "data" / name).read_text(encoding="utf-8")))
        assert domains <= {"example.com"}, f"{name}: {domains}"


def test_no_judge_delimiters_in_data():
    """The judge delimiter hardening changes text containing <<< or >>>; none may exist, so results stay valid."""
    assert not any("<<<" in r["text"] or ">>>" in r["text"] for r in ATTACKS + BENIGN)


def test_benign_conversations_are_deterministic():
    a, b = benign_conversations(5), benign_conversations(5)
    assert a == b
    assert all(3 <= len(c["turns"]) <= 5 for c in a)


def test_committed_results_have_no_errors_or_account_ids():
    for path in (ROOT / "results" / "raw").glob("*.jsonl"):
        text = path.read_text(encoding="utf-8")
        # 12-digit AWS account ids or ARNs (row ids like "a-380937051786" are hashes, hence the lookbehind)
        assert not re.search(r"(?<![\w-])\d{12}(?!\w)|arn:aws", text), path.name
        assert not any(r.get("error") for r in read_jsonl(path)), f"{path.name} has unretried errors"
