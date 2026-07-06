# NEXUS

> Identity-centric cyber resilience for critical infrastructure. NEXUS correlates detection, MITRE ATT&CK attribution, gated response, vulnerability prioritization, and digital-twin simulation around identity, then improves itself safely from analyst feedback.

FastAPI powers the API, Streamlit powers the dashboard, and HIDRA is the core engine. The demo runs offline by default from committed fixtures and a recorded LLM cache.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](README.md)
[![Install](https://img.shields.io/badge/One--command-setup-111827.svg)](README.md)

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Install](#install)
- [Run It](#run-it)
- [First Run Notes](#first-run-notes)
- [Features](#features)
- [Metrics Snapshot](#metrics-snapshot)
- [Self-Evolution](#self-evolution)
- [Security and Limits](#security-and-limits)
- [Project Layout](#project-layout)
- [Why the Requirements Are Split](#why-the-requirements-are-split)
- [License](#license)

## At a Glance

| What | Details |
|---|---|
| Mode | Offline by default, online optional |
| API | FastAPI + Uvicorn |
| UI | Streamlit SOC console |
| Data | SQLite + local vector store + committed fixtures |
| Install | `python install.py`, `npm run setup:full`, or `npx github:sriman676/NEXUS full` |
| Launch | `uvicorn main:app --port 8000` and `streamlit run dashboard/app.py` |

## What’s Included

- One-command bootstrap for Windows, macOS, and Linux.
- Node-friendly wrapper for teams that prefer `npm`.
- Clear first-run notes for the offline/online split.
- A compact feature overview and a more scan-friendly structure.
- A GitHub-ready description you can copy into the repository summary.

## Overview

NEXUS is an identity-centric cyber resilience platform for critical infrastructure. It brings detection,
MITRE ATT&CK attribution, gated response, vulnerability prioritization, and digital-twin simulation into one
identity-first control loop.

## Architecture

```mermaid
flowchart LR
  E[Events / logs] --> O[Orchestrator\nasync, degrade-safe]
  O --> D[Anomaly Agent\nper-identity IsolationForest]
  D --> H[HIDRA Engine\nIdentity graph + CARW risk]
  D --> A[Attribution Agent\nMITRE ATT&CK RAG + memory]
  A --> R[Response Agent\npolicy table + blast-radius gate]
  R --> L[(Hash-chained audit log)]
  H --> V[Vuln Agent\nidentity-weighted CVE queue]
  H --> T[Digital Twin\nwhat-if on a graph copy]
  D & A & R --> F[Analyst feedback\nconfirm / reject / label]
  F --> E2[EVOLVE loop\nbounded, versioned, freezable]
  E2 -->|thresholds + CARW drift| H
  E2 --> M[(nexus_incidents\ninstitutional memory)]
  M --> A
  O --> API[/FastAPI API/] --> UI[Streamlit dashboard]
```

## What Makes It Different

- Identity is the primary correlation key across the whole system.
- Detection, attribution, response, and vulnerability triage feed each other instead of living in separate silos.
- EVOLVE updates thresholds and weights without requiring frontend changes.
- Safety is built in: bounded drift, rollback snapshots, audited actions, and blast-radius gating.

## Install

Run this from the repository root on Windows, macOS, or Linux:

```bash
python install.py
```

If you prefer Node tooling, use:

```bash
npm run setup:full
```

If you want a command-style entry point, use:

```bash
npx github:sriman676/NEXUS full
```

Once the package is published to npm, the command can be installed globally and used as `nexus`.

All of these commands do the same full setup: create or reuse `.venv`, install the pinned lockfile, seed the demo environment, and print the exact commands to start the API and dashboard.

If you want the CLI form without the explicit `full` argument after publishing, use `nexus`.

If you only want dependencies without seeding the demo, use:

```bash
python install.py --skip-demo
```

## Manual Install

Use this if you prefer to control each step yourself.

### Bash / macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.lock.txt
python scripts/setup_demo.py --reset
```

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.lock.txt
python scripts/setup_demo.py --reset
```

### Windows Command Prompt

```bat
python -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.lock.txt
python scripts/setup_demo.py --reset
```

## Run It

```bash
uvicorn main:app --port 8000
streamlit run dashboard/app.py
```

Open `http://localhost:8000/health` for the API health check and `http://localhost:8501` for the dashboard.

## First Run Notes

- `scripts/setup_demo.py --reset` seeds SQLite, the graph snapshot, baselines, and the initial config.
- The first run may download the MiniLM embedding model and MITRE ATT&CK fixtures; after that, the demo is offline.
- `DEMO_MODE=offline` is the default and does not require a NIM key.
- To enable online LLM mode, set `DEMO_MODE=online`, `NVIDIA_API_KEY`, and `NIM_MODEL` in `.env`.

## Features

- Offline-first demo mode with deterministic fixtures.
- Identity graph scoring and cohort-aware anomaly detection.
- MITRE ATT&CK attribution with citation-backed retrieval.
- Response gating for low-risk automation and human escalation.
- Digital twin simulation for what-if analysis.
- Self-evolution with bounded threshold tuning, config snapshots, and auditability.

## Project Layout

- `agents/` anomaly, attribution, response, digital-twin, and vulnerability agents
- `api/` FastAPI routes and dependency wiring
- `core/` HIDRA graph, features, topology, and risk scoring
- `dashboard/` Streamlit UI and pages
- `data/` fixtures, synthetic scenarios, and metrics
- `db/` database models and session setup
- `eval/` benchmark harness and charts
- `evolve/` bounded self-improvement loop
- `llm/` offline and NVIDIA NIM client logic
- `playbooks/` playbook definitions and audit support
- `rag/` retrieval and ingestion for ATT&CK and memory
- `tests/` offline regression and smoke tests

## Metrics Snapshot

Detection uses a 5-minute window. A window is malicious if it overlaps an injected SILENT VAULT stage.

| Metric | NEXUS | Naive baseline |
|---|---:|---:|
| Precision | 0.14 | 0.10 |
| Recall | 1.00 | 0.33 |
| FPR | 0.27 | 0.13 |
| F1 | 0.24 | 0.15 |
| Stages detected | 6 / 6 | - |

Baseline means static `|z| > 3` on `bytes_out` and `failed_auth` only, with no identity graph or adaptive loop.

## Self-Evolution

EVOLVE is designed to be safe first:

- Bounded thresholds in the configured range.
- Limited CARW weight drift per cycle.
- Versioned snapshots for rollback.
- Hash-chained audit entries for every adaptation.
- Immediate freeze support with `EVOLVE_ENABLED=false`.

The main mechanisms are per-cohort threshold tuning, CARW nudging, baseline refresh with poisoning guards, playbook efficacy ranking, and institutional memory for confirmed incidents.

## Security and Limits

- No secrets are committed; `.env` stays local.
- SQL is parameterized through SQLAlchemy.
- The audit log is tamper-evident, not tamper-proof.
- Playbooks are simulated, not connected to live EDR or firewall tooling.
- There is no production authn/authz layer in the demo.
- CORS is open for local development only.

See `docs/generated/THREATMODEL.md` for the full threat model.

## Why the Requirements Are Split

- `requirements.txt` is the direct dependency list for local development and installs.
- `requirements.lock.txt` is the reproducible, fully pinned environment used by the installer.
- If you want maximum stability, always install from the lockfile.

## License

NEXUS is released under the MIT License. See [LICENSE](LICENSE) for the full text.
