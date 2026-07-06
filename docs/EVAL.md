# EVAL — Benchmark Harness (deep-dive)
> `eval/run_benchmarks.py` → `eval/metrics.json` + PNG charts. Every number on any slide, README, or dashboard card comes from here. No hand-typed metrics anywhere, ever.

## 1. What it runs
```
python eval/run_benchmarks.py            # full: scenario A, baseline comparator, optional CICIDS, charts
python eval/run_benchmarks.py --compare-evolution   # A → feedback → evolve → B delta (EVOLVE.md §6)
```

## 2. Metrics definitions (windowed on the attack day; window = 5 min)
- **Detection precision/recall/FPR**: label a window MALICIOUS iff it overlaps an injected stage (ground truth from `attack_scenarios.ground_truth()`); predicted-positive iff an AnomalyEvent fired in it. Report per stage + aggregate.
- **MTTD per stage**: `detection_ts − injection_ts` (seconds, simulated clock). Report per-stage + median.
- **Attribution accuracy (technique level)**: for each detected stage, correct iff the stage's ground-truth T-ID ∈ attributed ttp_cluster. Also report mean attribution confidence and citation coverage (% of attributed T-IDs with a chunk citation — should be 100% by construction).
- **Response automation coverage**: autonomous executions / total triggered actions; plus gate-correctness (0 violations of the blast-radius rule — must be 0).
- **Audit integrity**: chain verification pass + % of actions with audit rows (must be 100%).
- **Evolution delta** (with flag): fp_count, median MTTD, attribution confidence — run A vs run B after one feedback+evolve cycle. Report honestly, positive or not.

## 3. Naive baseline comparator (in-repo, so the comparison is reproducible)
`eval/baseline_detector.py`: static per-feature z-score thresholding (|z|>3 on bytes_out and failed_auth only), no identity context, no adaptation. Run the same scenario through it → same metric set. The headline table is NEXUS vs baseline, same data, same definitions. Do NOT compare against numbers from papers — different preprocessing makes those incomparable; say so in README if asked.

## 4. Optional CICIDS2017 table
If `data/raw/cicids2017/` present: IsolationForest on the mapped feature subset, stratified 80/20, report precision/recall/F1/FPR **labelled "local split, mapped features"**. State the limitation: CICIDS lacks identity signals, so this validates the anomaly component only, not the identity story.

## 5. Outputs
```
eval/metrics.json      # single source of truth; /api/metrics serves it
eval/charts/*.png      # per-stage MTTD bar, NEXUS-vs-baseline grouped bars, evolution A/B delta
eval/report.md         # generated from report_template.md with the numbers filled in
```
`metrics.json` schema (top-level keys): `detection{}, mttd{}, attribution{}, response{}, audit{}, baseline{}, evolution{}?, cicids{}?, generated_at, git_sha`.

## 6. Honesty rules (restated because they win judge Q&A)
- Simulated-clock MTTD is labelled "simulated" everywhere it appears.
- If a metric is bad, it ships anyway; the README discusses it. A visible limitation beats a discovered lie.
- `generated_at` + `git_sha` printed on the dashboard metrics card — provenance for every number.
