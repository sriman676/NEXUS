"""Seeded synthetic identity-log generator (docs/DATA.md §1).

Deterministic: same seed → byte-identical corpus. Produces 7 "clean days" for
baseline training plus a hook to inject the attack day (data/attack_scenarios.py).

Event schema:
  {ts, identity_id, device_id, event_type, src_ip, dst_asset,
   bytes_in, bytes_out, process, command, success}
"""
from __future__ import annotations

import json
import os
import random
from datetime import datetime, timedelta, timezone

# Core demo actors (docs/DATA.md §1). Full 60-user topology is seeded in setup_demo.
SYNTHETIC_IDENTITIES = [
    {"identity_id": "u_admin_01", "role": "sysadmin", "clearance": "HIGH", "dept": "IT"},
    {"identity_id": "u_priya_hr", "role": "hr_officer", "clearance": "MEDIUM", "dept": "HR"},  # scenario victim
    {"identity_id": "u_ops_03", "role": "operator", "clearance": "LOW", "dept": "OPS"},
    {"identity_id": "svc_backup", "role": "service_account", "clearance": "HIGH", "dept": "IT"},
    {"identity_id": "api_grade_sync", "role": "api_key", "clearance": "MEDIUM", "dept": "ENG"},
]

# Per-role behaviour means — drive deterministic sampling.
ROLE_PROFILES = {
    "sysadmin":        {"device": "dev_admin01", "assets": ["AD_DC01", "SCADA_GW", "FILE_SRV"], "sess": 55, "bin": 4.0, "bout": 2.0, "priv": 0.15, "fail": 0.03, "procs": ["powershell.exe", "mmc.exe", "ssh"], "cmds": ["get-aduser", "restart-service", "gpupdate /force"]},
    "hr_officer":      {"device": "dev_priya", "assets": ["HR_PORTAL", "FILE_SRV"], "sess": 35, "bin": 2.0, "bout": 0.5, "priv": 0.01, "fail": 0.02, "procs": ["outlook.exe", "chrome.exe", "winword.exe"], "cmds": ["open record", "export payroll", "search employee"]},
    "operator":        {"device": "dev_ops03", "assets": ["SCADA_GW", "HMI_01"], "sess": 45, "bin": 1.5, "bout": 0.6, "priv": 0.02, "fail": 0.02, "procs": ["scadaclient.exe", "chrome.exe"], "cmds": ["read tag", "ack alarm", "trend view"]},
    "service_account": {"device": "dev_backup", "assets": ["FILE_SRV", "EXAM_DB"], "sess": 120, "bin": 8.0, "bout": 6.0, "priv": 0.05, "fail": 0.005, "procs": ["backupsvc.exe", "robocopy"], "cmds": ["backup start", "backup verify"]},
    "api_key":         {"device": "dev_apigw", "assets": ["EXAM_DB", "GRADE_API"], "sess": 5, "bin": 0.8, "bout": 0.3, "priv": 0.0, "fail": 0.01, "procs": ["api-gateway"], "cmds": ["GET /grades", "POST /sync"]},
}

# Deterministic clean-corpus start: Monday 2026-01-05, UTC.
CORPUS_START = datetime(2026, 1, 5, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SyntheticLogGenerator:
    def __init__(self, seed: int = 42):
        self.seed = seed

    def _rng(self, identity_id: str) -> random.Random:
        # Per-identity stream keyed off the base seed → order-independent determinism.
        return random.Random(f"{self.seed}:{identity_id}")

    def generate_baseline_logs(self, identity_id: str, days: int = 7,
                               events_per_day: int = 200, start_day: int = 0) -> list[dict]:
        ident = next((i for i in SYNTHETIC_IDENTITIES if i["identity_id"] == identity_id), None)
        if ident is None:
            raise ValueError(f"unknown identity {identity_id}")
        prof = ROLE_PROFILES[ident["role"]]
        rng = self._rng(identity_id)
        events: list[dict] = []
        for day in range(start_day, start_day + days):
            day_start = CORPUS_START + timedelta(days=day)
            weekday = day_start.weekday()  # 0=Mon..6=Sun
            n = events_per_day if weekday < 5 else max(1, events_per_day // 8)
            for _ in range(n):
                if weekday < 5 and rng.random() > 0.05:
                    hour = rng.randint(9, 17)            # work hours
                else:
                    hour = rng.choice([6, 7, 8, 19, 20, 21])  # rare off-hours
                minute, second = rng.randint(0, 59), rng.randint(0, 59)
                ts = day_start + timedelta(hours=hour, minutes=minute, seconds=second)
                success = rng.random() > prof["fail"]
                events.append({
                    "ts": _iso(ts),
                    "identity_id": identity_id,
                    "device_id": prof["device"],
                    "event_type": "auth" if not success else rng.choice(["access", "process", "auth"]),
                    "src_ip": f"10.20.{(hash(identity_id) % 250) + 1}.{rng.randint(2, 254)}",
                    "dst_asset": rng.choice(prof["assets"]),
                    "bytes_in": round(max(0.0, rng.gauss(prof["bin"], prof["bin"] * 0.3)) * 1_000_000),
                    "bytes_out": round(max(0.0, rng.gauss(prof["bout"], prof["bout"] * 0.3)) * 1_000_000),
                    "process": rng.choice(prof["procs"]),
                    "command": rng.choice(prof["cmds"]),
                    "success": success,
                    "label": "benign",
                })
        events.sort(key=lambda e: e["ts"])
        return events

    def generate_clean_corpus(self, days: int = 7, events_per_day: int = 200) -> list[dict]:
        corpus: list[dict] = []
        for ident in SYNTHETIC_IDENTITIES:
            corpus.extend(self.generate_baseline_logs(ident["identity_id"], days, events_per_day))
        corpus.sort(key=lambda e: (e["ts"], e["identity_id"]))
        return corpus

    def build_demo_state(self, out_path: str = "data/synthetic_demo.json",
                         days: int = 7, events_per_day: int = 200) -> dict:
        from data.attack_scenarios import inject_silent_vault
        clean = self.generate_clean_corpus(days, events_per_day)
        attack_day = inject_silent_vault(clean)
        state = {"clean_days": clean, "attack_day": attack_day}
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        return state


if __name__ == "__main__":
    g = SyntheticLogGenerator()
    c = g.generate_clean_corpus()
    print(f"clean corpus events: {len(c)}")
