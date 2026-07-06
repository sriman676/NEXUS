# PHASE 10 — Eval, README, polish, threat model
Open docs/EVAL.md, docs/SECURITY.md, docs/SCALABILITY.md, docs/DEMO_SCRIPT.md.
Build: `eval/baseline_detector.py`, `eval/run_benchmarks.py` (+ --compare-evolution), charts, `eval/report_template.md`; run it and wire `/api/metrics` + dashboard metrics card (with generated_at + git_sha).
Write README.md: quickstart (verified from a CLEAN venv — actually do this), architecture Mermaid diagram, metrics table FROM metrics.json, Security Notes (SECURITY.md limitations verbatim in spirit), Scaling section (SCALABILITY.md), honest limitations. Generate docs/generated/THREATMODEL.md per SECURITY.md.
Final SELF-REVIEW: full-suite pytest · clean-venv quickstart · offline money-shot + evolution beat dry run per DEMO_SCRIPT.md §1–2 · reconcile every TODO(owner) into PROGRESS.md's final list.
GATES: all of the above · commit `P10: release candidate` · tag `v1.0-hackathon`.
Print the owner's remaining TODO list and the demo-day boot commands. DONE.
