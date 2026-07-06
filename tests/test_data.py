"""P1 data-layer tests (docs/TESTING.md §3-P1)."""
import json

from data.synthetic import SyntheticLogGenerator
from data.attack_scenarios import (
    inject_silent_vault, inject_silent_vault_b, ground_truth,
)

EVENT_KEYS = {"ts", "identity_id", "device_id", "event_type", "src_ip",
              "dst_asset", "bytes_in", "bytes_out", "process", "command", "success"}


def test_clean_corpus_nonempty_schema():
    corpus = SyntheticLogGenerator().generate_clean_corpus()
    assert len(corpus) > 0
    for e in corpus[:50]:
        assert EVENT_KEYS.issubset(e.keys())
        assert isinstance(e["success"], bool)


def test_generator_deterministic_byte_identical():
    a = SyntheticLogGenerator(seed=42).generate_clean_corpus()
    b = SyntheticLogGenerator(seed=42).generate_clean_corpus()
    assert json.dumps(a) == json.dumps(b)


def test_attack_day_has_exactly_6_stages_fixed_ts():
    day = inject_silent_vault([])
    mal = [e for e in day if e.get("label") == "malicious"]
    stages = sorted({e["stage"] for e in mal})
    assert stages == [1, 2, 3, 4, 5, 6]
    gt = ground_truth("silent_vault")
    # every stage's declared ts appears among that stage's malicious events
    for stage, meta in gt.items():
        ts_set = {e["ts"] for e in mal if e["stage"] == stage}
        assert meta["ts"] in ts_set


def test_attack_day_deterministic():
    assert json.dumps(inject_silent_vault([])) == json.dumps(inject_silent_vault([]))


def test_variant_b_second_victim():
    gt_a = ground_truth("silent_vault")
    gt_b = ground_truth("silent_vault_b")
    assert gt_a[2]["identity"] == "u_priya_hr"
    assert gt_b[2]["identity"] == "u_ops_03"
    # same TTP surface
    assert [gt_a[s]["expected_ttps"] for s in gt_a] == [gt_b[s]["expected_ttps"] for s in gt_b]


def test_exfil_stage_bytes_out_spike():
    day = inject_silent_vault([])
    exfil = [e for e in day if e.get("stage") == 6]
    assert exfil and max(e["bytes_out"] for e in exfil) > 100_000_000
