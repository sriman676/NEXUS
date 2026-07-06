# SCALABILITY — Scaling Narrative (15% of judging)
> Written for README §Scaling + one slide. Everything here is architecture argument, not benchmark claims — do not invent throughput numbers.

## The story: every demo component has a named production substitute behind the same interface
| Demo component | Interface it hides behind | Production swap |
|---|---|---|
| SQLite | SQLAlchemy `database_url` | PostgreSQL (+ TimescaleDB for risk history) |
| ChromaDB | `ChromaClient` wrapper | pgvector / managed vector DB |
| NetworkX in-memory graph | `IdentityGraph` class | Neo4j / TigerGraph for >10⁵ identities |
| Synthetic event feed | `Orchestrator.process_event(dict)` | Kafka consumer feeding the same method |
| asyncio scheduler | orchestrator cycle methods | Celery/Temporal workers |
| Streamlit | REST API only (no direct DB) | Grafana/React SOC console on the same API |
| One NIM model | `LLMClient.complete(prompt_key, vars)` | model router; cache layer already exists |

Because the swap points are the wrapper classes, the scaling slide is credible: "we scale by replacing adapters, not rewriting logic."

## Algorithmic scaling arguments (true by construction)
- Baselines: per-identity where history exists, cohort fallback → training cost has an O(cohorts) floor, not O(identities); inference is O(1) model lookup + O(14) features.
- CARW scoring: O(dimensions)=O(5) per event; graph terms (blast radius) cached per identity, invalidated on edge change.
- Attribution LLM calls only fire above the anomaly threshold → LLM cost scales with alerts, not events (state the ratio measured in eval).
- EVOLVE cycles are O(feedback since last cycle), bounded arithmetic — negligible.
- Twin path enumeration is the worst scaler (simple-paths is exponential); capped depth 6 in demo; production note: probabilistic path sampling / PageRank-style reachability scoring.

## Deployment sketch (one diagram in the deck)
Edge collectors → Kafka → NEXUS core (K8s: orchestrator workers, HIDRA service, LLM gateway) → Postgres/pgvector/Neo4j → SOC console. Air-gapped CNI variant: everything on-prem, LLM = self-hosted NIM container — which is exactly why the NIM/OpenAI-compatible + offline-cache design was chosen (say this; it turns a demo constraint into an architecture decision).
