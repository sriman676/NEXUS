"""Record LLM responses into data/fixtures/llm_cache.json (docs/LLM_LAYER.md §7).

Owner runs ONCE in online mode before recording the video; the video runs offline.
Prints a coverage report: prompt_keys exercised vs registry (must be 100%).
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings
from llm import prompts
from llm.client import LLMClient

log = logging.getLogger("nexus.record")

# Representative, stable variables per prompt_key (P5/P9 agents reuse the same construction).
SAMPLES = {
    "attribution": {"identity_role": "hr_officer", "evidence": ["failed_auth", "new_device", "exfil"],
                    "candidate_ttps": ["T1110", "T1078"], "chunk_ids": ["T1110", "T1078", "T1021"]},
    "next_stage": {"confirmed_ttps": ["T1078"], "chunk_ttps": ["T1021", "T1005", "T1041"]},
    "incident_summary": {"identity": "u_priya_hr", "assets": ["EXAM_DB"],
                         "techniques": ["T1078", "T1021"], "auto_actions": ["PB-1"],
                         "pending_actions": ["PB-2"]},
    "twin_explain": {"path": "u_priya_hr->dev_attacker_new->EXAM_DB",
                     "control_change": "disable svc_backup", "before": 3, "after": 1},
    "vuln_remediation": {"cves": [{"cve_id": "CVE-2021-34527", "product": "Windows Print Spooler"}]},
}


async def record() -> dict:
    client = LLMClient(settings)
    exercised, sources = set(), {}
    for key in prompts.PROMPT_KEYS:
        resp = await client.complete(key, SAMPLES[key])
        exercised.add(key)
        sources[key] = resp.source
    if settings.demo_mode == "online" and settings.nvidia_api_key:
        client.save_cache()
        log.info("cache written → %s", client.cache_path)
    coverage = len(exercised) / len(prompts.PROMPT_KEYS)
    report = {"coverage": coverage, "sources": sources,
              "missing": sorted(prompts.PROMPT_KEYS - exercised)}
    return report


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    rep = asyncio.run(record())
    print(f"Coverage: {rep['coverage']*100:.0f}%  sources={rep['sources']}")
    if rep["missing"]:
        print("MISSING:", rep["missing"])
    if settings.demo_mode != "online":
        print("NOTE: offline mode — responses are templates; rerun with DEMO_MODE=online + NVIDIA_API_KEY to populate cache.")
