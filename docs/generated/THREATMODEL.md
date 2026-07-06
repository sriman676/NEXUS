# NEXUS — Threat Model (STRIDE-lite over the prototype's own attack surface)
> Per docs/SECURITY.md §"Threat model one-pager". Honest status column — a visible limitation
> beats a discovered lie. NEXUS is a security tool; modelling its own surface is the point.

| # | STRIDE | Surface | Threat | Status in prototype | Production hardening |
|---|--------|---------|--------|---------------------|----------------------|
| 1 | Spoofing | `POST /api/identities/event` | Attacker injects forged events to poison behaviour | **Accepted (noted)** — demo trusts the feed | mTLS collectors + signed event envelopes |
| 2 | Spoofing | API / dashboard | No caller authentication | **Open (noted)** — out of hackathon scope | SSO + RBAC; NEXUS monitors those identities too |
| 3 | Tampering | `audit_log` | Silent edit of a response/evolution record | **Mitigated** — hash-chained, `verify_chain()` demoed | Anchor periodic chain heads to external WORM store |
| 4 | Tampering | SQLite DB file | Full DB rewrite (incl. chain) | **Evident, not proof** — attacker with DB write can rebuild chain | External anchoring; append-only store |
| 5 | Repudiation | Approvals / feedback | "I didn't approve/mark that" | **Mitigated** — `operator_id` on every decision + in the chain | Signed operator identity, audit export |
| 6 | Info disclosure | Local services | Data leak via API | **Contained** — localhost only, CORS demo-scoped | TLS, network policy, field-level authz |
| 7 | Info disclosure | LLM prompt | Sensitive context sent to model | **Contained** — offline cache default; NIM is OpenAI-compatible/self-hostable | On-prem NIM container (air-gapped CNI) |
| 8 | DoS | Event/replay endpoints | Flood of events | **Out of scope (noted)** | Rate limiting, backpressure at Kafka ingress |
| 9 | Elevation | No authz layer | Any caller acts as admin | **Open (noted)** | RBAC, least-privilege playbook connectors |
| 10 | Poisoning | EVOLVE feedback loop | Malicious FP-marking drifts detection | **Mitigated** — bounds + step caps + MALICIOUS-verdict exclusion + operator-attributed, audited feedback | Feedback quorum + anomaly detection on feedback itself |

## Non-adaptive by design
The blast-radius safety gate and the audit chain are **excluded from EVOLVE** — no learned signal can
loosen a containment safety bound or rewrite history. Stated explicitly because it is the core safety claim.
