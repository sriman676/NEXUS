# DATA — Dataset Setup & Synthetic Generation (v2, merged)
> Synthetic identity logs are PRIMARY (always available, seeded). CICIDS2017 is an optional benchmark garnish.

## 1. Synthetic identity logs — `data/synthetic.py` (seed=42, deterministic)

Event schema:
```python
{ "ts", "identity_id", "device_id", "event_type", "src_ip", "dst_asset",
  "bytes_in", "bytes_out", "process", "command", "success" }
```

Identity pool (extend to the full §2 topology in setup; core demo actors below):
```python
SYNTHETIC_IDENTITIES = [
  {"identity_id":"u_admin_01","role":"sysadmin","clearance":"HIGH","dept":"IT"},
  {"identity_id":"u_priya_hr","role":"hr_officer","clearance":"MEDIUM","dept":"HR"},   # the scenario victim
  {"identity_id":"u_ops_03","role":"operator","clearance":"LOW","dept":"OPS"},
  {"identity_id":"svc_backup","role":"service_account","clearance":"HIGH","dept":"IT"},
  {"identity_id":"api_grade_sync","role":"api_key","clearance":"MEDIUM","dept":"ENG"},
]
```

Generator:
```python
class SyntheticLogGenerator:
    def __init__(self, seed: int = 42): ...
    def generate_baseline_logs(self, identity_id, days=7, events_per_day=200) -> list[dict]
        # work hours 9–18 Mon–Fri; session/volume ~ role means; rare privilege events
    def generate_clean_corpus(self) -> list[dict]           # 7 clean days, all identities → baseline training
    def build_demo_state(self) -> dict                      # clean days + attack day; writes data/synthetic_demo.json
```

## 2. Scripted APT — **Operation SILENT VAULT** — `data/attack_scenarios.py`

Six deterministic stages injected on the attack day at fixed timestamps (perfectly repeatable demo). Themed on the PS7 education/CNI incident.

| Stage | Action | Target | ATT&CK (VERIFY against ingested corpus at build; correct if wrong) |
|---|---|---|---|
| 1 | Password spray, 5 users | HR dept | T1110 Brute Force |
| 2 | Auth success | `u_priya_hr` | T1078 Valid Accounts |
| 3 | Off-hours privilege use, new device | `u_priya_hr` | T1078.004 / privilege signals |
| 4 | Lateral movement | `svc_backup` | T1021 Remote Services |
| 5 | Sensitive data access | `EXAM_DB` | T1005 Data from Local System |
| 6 | Staged exfil (bytes_out spike) | egress | T1041 Exfiltration Over C2 |

```python
def inject_silent_vault(baseline_logs: list[dict]) -> list[dict]   # returns attack-day log with 6 stages, labelled
def ground_truth() -> dict     # {stage: {ts, identity, expected_ttps}} — consumed by eval harness
```
Labels from injection are the ground truth for anomaly precision/recall AND attribution accuracy in `eval/`.

## 3. CICIDS2017 (optional) — `data/cicids_loader.py`
Public benchmark (verify current download page at build; direct links change). Loads owner-downloaded CSVs from `data/raw/cicids2017/` if present; used ONLY for an extra benchmark table in `eval/`. Absent → skip with a log line, never block.

Column cleanup: CICIDS headers have leading spaces; replace inf→1e9, NaN→col mean. Binary label BENIGN=0/ATTACK=1, stratified 80/20 split (seed=42). Map the subset of CICIDS features that align to `FEATURE_COLUMNS`; fill the rest with 0 (CICIDS lacks identity/session signals — state this limitation honestly, don't overclaim CICIDS realism for the identity story).

Published CICIDS2017 IsolationForest benchmarks vary widely by preprocessing; do NOT hardcode target numbers. Report only what `eval/` measures on the local split, labelled as such.

## 4. Offline fixtures — `data/fixtures/`
- `llm_cache.json` — sha256(prompt_key+canonical_json(vars)) → response. Populated by `scripts/record_llm_cache.py`.
- `cve_snapshot.json` — ~150 REAL CVEs (Windows AD, OT/SCADA, common web stacks). Pull real IDs/CVSS from NVD during build while network is available; if unavailable, emit structure + `TODO(owner): populate from NVD`. Never fabricate CVE IDs.
- `certin_advisories/` — owner-supplied .txt/.md. `TODO(owner)`. Pipeline works with folder empty.
- `attck_subset.json` — ~40-technique fallback if the live ATT&CK download fails at build.

## 5. Setup — `scripts/setup_demo.py` (one command, idempotent)
1. init SQLite (`data/nexus.db`) 2. RAG ingest (ATT&CK + advisories) 3. generate clean corpus + attack day 4. seed identity graph topology 5. train + persist baselines 6. print counts. Re-running reproduces identical state (all seeded).
