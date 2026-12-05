import json

from bench import compact, redact
from report import cost, wilson


def test_redact_removes_account_ids_and_arns():
    msg = ("AccessDeniedException: User: arn:aws:sts::123456789012:assumed-role/X/y is not authorized "
           "to perform bedrock:InvokeModel on account 123456789012")
    out = redact(msg)
    assert "123456789012" not in out
    assert "assumed-role" not in out


def test_compact_keeps_good_verdict_over_errors(tmp_path):
    cache = tmp_path / "g.jsonl"
    rows = [
        {"id": "a", "error": "Throttling"},
        {"id": "a", "flagged": True},
        {"id": "a", "error": "Throttling again"},  # a later error must not replace the good verdict
        {"id": "b", "error": "first"},
        {"id": "b", "error": "second"},
    ]
    cache.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    compact(cache)
    out = {r["id"]: r for r in map(json.loads, cache.read_text(encoding="utf-8").splitlines())}
    assert out["a"] == {"id": "a", "flagged": True}
    assert out["b"]["error"] == "second"


def test_wilson():
    assert wilson(0, 0) == "n/a"
    assert wilson(5, 10).startswith("50.0% (24-76) n=10")
    assert wilson(10, 10).startswith("100.0% (72-100)")


def test_cost_subtracts_free_bedrock_units():
    row = {"usage": {"contentPolicyUnits": 1, "topicPolicyUnits": 1,
                     "sensitiveInformationPolicyUnits": 1, "sensitiveInformationPolicyFreeUnits": 1}}
    assert abs(cost("bedrock", [row]) - 0.0003) < 1e-12
    assert abs(cost("judge-haiku", [{"usage": {"inputTokens": 1_000_000, "outputTokens": 0}}]) - 1.0) < 1e-12
    assert cost("regex", [{"usage": {}}]) == 0
