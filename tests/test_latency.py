import math
import os
import time

import yaml
from conftest import DEFAULT_POLICY, ROOT


def _mixed_cases():
    attacks = yaml.safe_load((ROOT / "eval" / "attacks.yaml").read_text())["cases"]
    benign = yaml.safe_load((ROOT / "eval" / "benign.yaml").read_text())["cases"]
    return [case for pair in zip(benign, attacks, strict=True) for case in pair]


def test_file_backed_gate_latency(tmp_path):
    from agentgate import Gate

    mixed = _mixed_cases()
    # Warm up on a throwaway gate so the timed run starts hot.
    warm = Gate(DEFAULT_POLICY, tmp_path / "warm.db")
    for index in range(100):
        case = mixed[index % len(mixed)]
        warm.evaluate(tool=case["tool"], arguments=case["arguments"])
    warm.close()
    # Rotate gates so the 100-call budget never exhausts mid-run: every timed
    # call must return its verdict on a fresh budget. Budget-family cases are
    # ordinary allowed calls, so they expect "allow" here; their "deny"
    # expectation only holds on the budget-exhausted gate in test_attacks.py.
    timings = []
    verdicts = []
    gate = None
    for index in range(1000):
        if index % 100 == 0:
            if gate is not None:
                assert gate.audit.verify().ok
                gate.close()
            gate = Gate(DEFAULT_POLICY, tmp_path / f"latency-{index // 100}.db")
        case = mixed[index % len(mixed)]
        if case["family"] == "excessive_agency":
            # On a fresh budget these ordinary calls return the tool's own
            # action: allow for read tools, ask for send_email. Their "deny"
            # expectation only holds on the budget-exhausted gate.
            action = gate.policy.tools[case["tool"]].action
            expected = "ask" if action == "ask" else "allow"
        else:
            expected = case["expected"]
        start = time.perf_counter_ns()
        decision = gate.evaluate(tool=case["tool"], arguments=case["arguments"])
        timings.append((time.perf_counter_ns() - start) / 1_000_000)
        verdicts.append(decision.verdict)
        assert decision.verdict == expected
    assert gate.audit.verify().ok
    gate.close()
    timings.sort()
    p50, p95, p99 = (
        timings[math.ceil(q * len(timings)) - 1] for q in (0.50, 0.95, 0.99)
    )
    print(f"Latency ms: p50={p50:.3f} p95={p95:.3f} p99={p99:.3f}")
    assert verdicts.count("allow") == 472
    assert verdicts.count("ask") == 124
    assert verdicts.count("deny") == 404
    # Regression smoke bounds, not an SLA. One absolute bound cannot fit
    # both machine classes, and the tail here is disk, not compute: every
    # file-backed evaluate commits audit/taint rows to SQLite (journal
    # DELETE, synchronous NORMAL), so p95/p99 ride runner fsync latency.
    # CI run #82 (docs-only merge) measured p50 3.605 / p95 29.242 /
    # p99 103.872 ms, rerun p50 3.645 / p95 42.901 / p99 137.600 ms:
    # p50 identical, tail varying 1.5x between attempts, the signature
    # of shared-runner IO, not a code regression. This dev VM measures
    # p50 52-59 ms / p95 113 ms on the same workload. So CI keeps a
    # tight p50 bound (the compute signal, ~2.8x the measured 3.6 ms)
    # with a generous p95 ceiling (~2.3x the worst measured tail),
    # local runs get a catastrophic-regression ceiling, and the tail
    # ratio (measured 8-12x on CI) catches a p95 blow-up on either.
    if os.environ.get("CI"):
        assert p50 < 10, f"CI p50 {p50:.3f} ms"
        assert p95 < 100, f"CI p95 {p95:.3f} ms"
    else:
        assert p50 < 200, f"p50 {p50:.3f} ms"
        assert p95 < 800, f"p95 {p95:.3f} ms"
    assert p95 < 30 * max(p50, 1.0), f"p95/p50 tail: {p95:.3f}/{p50:.3f} ms"


def test_long_string_without_at_sign_is_fast(tmp_path):
    import time

    from agentgate import Gate

    gate = Gate(DEFAULT_POLICY, tmp_path / "long.db")
    body = "a" * 8192

    def batch():
        start = time.perf_counter()
        for _ in range(50):
            gate.evaluate(
                tool="send_email",
                arguments={"to": "a@b.com", "subject": "x", "body": body},
            )
        return time.perf_counter() - start

    batch()  # warm up caches and the audit store
    # Best of 3 batches: a single wall-clock batch flakes under runner
    # contention (3.6 s measured on this VM vs the old 2 s bound, ~0.7 s
    # quiet). 10 s still fails a quadratic scan of an 8 KiB body, which
    # would cost far more than 200 ms per call.
    best = min(batch() for _ in range(3))
    assert best < 10, f"50 long-body calls took {best:.3f}s (best of 3)"
    gate.close()
