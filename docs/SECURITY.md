# SECURITY — Prototype Security Posture
> A security platform with sloppy security loses judge trust instantly. Cheap, visible hygiene + an honest threat note. Owner is a security researcher — expect probing Q&A.

## Implemented hygiene (all enforced, all cheap)
1. No secrets in code; `.env` git-ignored; `.env.example` committed with empty values.
2. SQLAlchemy parameterized queries only — zero string-built SQL (grep-tested in CI-style check: no f-string containing `SELECT|INSERT|UPDATE` outside models).
3. No `eval`/`exec`/`pickle.loads` on external data anywhere (joblib is used only on self-produced model files — note this explicitly).
4. Pydantic validation at every API boundary; reject unknown fields on POST bodies (`model_config = ConfigDict(extra="forbid")`).
5. LLM output is DATA, never code: parsed JSON is schema-validated; T-IDs post-filtered against corpus; LLM never selects or gates playbooks (deterministic rules do).
6. Hash-chained audit log; `verify_chain()` exposed and demoed.
7. Dependency freeze (`requirements.lock.txt`) committed → reproducible env.
8. CORS is open for localhost demo — commented as demo-only, with the production note below.

## Honest limitations (put in README "Security Notes" — do NOT hide these)
- No authn/authz on the API/dashboard: out of hackathon scope; production would front this with SSO + RBAC (and NEXUS itself would monitor those identities — nice closing line).
- Playbooks are simulated; real EDR/firewall integration would need signed, least-privilege connectors.
- SQLite hash chain is tamper-EVIDENT, not tamper-PROOF (an attacker with DB write access could rebuild the whole chain); production: anchor periodic chain heads to an external store/WORM log.
- EVOLVE feedback poisoning surface: mitigations in EVOLVE.md §8 (bounds, caps, operator-attributed feedback, poisoning-guarded retraining); full defense would add feedback quorum + anomaly detection on the feedback itself.

## Threat model one-pager (generate as `docs/generated/THREATMODEL.md` in P10)
STRIDE-lite over the prototype's own surface: spoofed events into POST /identities/event (demo accepts them — note it), tampering (audit chain), repudiation (operator_id on every decision), info disclosure (local-only), DoS (out of scope), elevation (no auth — noted). One table, ten rows, honest status column. Judges rarely see a hackathon team threat-model its own tool — cheap Innovation points.
