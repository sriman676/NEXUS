"""Prompt registry (docs/LLM_LAYER.md §6, NEXUS-BUILD.md §7). System prompts verbatim.

prompt_key ∈ {attribution, incident_summary, twin_explain, next_stage, vuln_remediation}.
"""
from __future__ import annotations

SYSTEM: dict[str, str] = {
    "attribution": (
        "You are the attribution analyst inside NEXUS, a cyber-resilience platform. You receive "
        "(a) alert evidence for one identity cluster and (b) retrieved reference chunks from MITRE "
        "ATT&CK and CERT-In advisories. Rules: cite ONLY technique IDs that literally appear in the "
        "retrieved chunks; if evidence is insufficient, say so and lower confidence; output strict "
        "JSON matching the provided schema; never invent campaign names — use "
        "'UNATTRIBUTED-CAMPAIGN-<n>' unless a retrieved chunk names one."
    ),
    "incident_summary": (
        "You write a 5-sentence incident summary for a SOC lead: what happened, which "
        "identities/assets, attributed techniques, actions taken automatically, actions awaiting "
        "approval. Plain language, no speculation beyond provided facts, strict JSON: "
        "{summary, severity, recommended_next_step}."
    ),
    "twin_explain": (
        "Explain in <=4 sentences why the given attack path is dangerous and what the simulated "
        "control change achieves, using only the provided path and graph facts."
    ),
    "next_stage": (
        "Given confirmed ATT&CK techniques and retrieved technique chunks, list the 1-3 most likely "
        "NEXT techniques in this kill chain. Only IDs present in the retrieved chunks. Strict JSON: "
        "{predicted_next_ttps:[{id,name,rationale}]}."
    ),
    "vuln_remediation": (
        "For each CVE record provided, write a one-sentence remediation action using only the "
        "provided fields. No invented version numbers. Strict JSON list."
    ),
}

USER_TEMPLATES: dict[str, str] = {
    "attribution": (
        "Identity role: {identity_role}\n"
        "Alert evidence (signals): {evidence}\n"
        "Candidate technique IDs found in retrieved chunks: {candidate_ttps}\n"
        "Retrieved chunk ids: {chunk_ids}\n"
        "Return JSON: {{\"ttp_cluster\":[{{\"id\",\"name\",\"confidence\"}}],\"campaign_id\","
        "\"kill_chain_stage\",\"predicted_next_ttps\":[],\"attribution_confidence\","
        "\"citations\":[]}}"
    ),
    "incident_summary": (
        "Identity: {identity}\nAssets: {assets}\nAttributed techniques: {techniques}\n"
        "Automatic actions: {auto_actions}\nAwaiting approval: {pending_actions}\n"
        "Return JSON: {{\"summary\",\"severity\",\"recommended_next_step\"}}"
    ),
    "twin_explain": (
        "Attack path: {path}\nProposed control change: {control_change}\n"
        "Crown jewels reachable before: {before}; after: {after}."
    ),
    "next_stage": (
        "Confirmed techniques: {confirmed_ttps}\n"
        "Technique IDs present in retrieved chunks: {chunk_ttps}\n"
        "Return JSON: {{\"predicted_next_ttps\":[{{\"id\",\"name\",\"rationale\"}}]}}"
    ),
    "vuln_remediation": (
        "CVE records: {cves}\n"
        "Return a JSON list, one object per CVE: [{{\"cve_id\",\"remediation\"}}]"
    ),
}

EXPECTS_JSON = {"attribution", "incident_summary", "next_stage", "vuln_remediation"}

PROMPT_KEYS = set(SYSTEM.keys())
assert PROMPT_KEYS == set(USER_TEMPLATES.keys()), "SYSTEM and USER_TEMPLATES keys must match"


def render(prompt_key: str, variables: dict) -> str:
    return USER_TEMPLATES[prompt_key].format(**variables)
