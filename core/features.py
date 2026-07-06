"""14-feature behaviour vector (docs/HIDRA_ENGINE.md §3.2). Column order is a contract."""
from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone

import numpy as np

FEATURE_COLUMNS = [
    "hour_of_day",            # 0–23
    "day_of_week",            # 0–6
    "session_duration_mins",
    "request_count",
    "failed_auth_count",
    "new_device_flag",        # 0/1
    "privilege_esc_count",
    "bytes_sent_mb",
    "bytes_recv_mb",
    "exfil_ratio",            # bytes_sent / max(bytes_recv, ε)
    "unique_endpoints",
    "command_entropy",        # Shannon entropy over command tokens
    "inter_event_timing_std",
    "lateral_hop_count",      # new assets/IPs touched in session
]
N_FEATURES = 14
_EPS = 1e-6

_PRIV_TOKENS = ("priv", "domain admins", "whoami", "net group", "gpupdate", "sudo", "runas")


def _parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def command_entropy(commands: list[str]) -> float:
    tokens: list[str] = []
    for c in commands:
        tokens.extend(str(c).lower().split())
    if not tokens:
        return 0.0
    counts = Counter(tokens)
    total = len(tokens)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def extract_features(event: dict, known_devices: set[str] | None = None) -> np.ndarray:
    """Single-event feature vector, shape (1, 14). Aggregate view via extract_window_features."""
    return extract_window_features([event], known_devices)


def extract_window_features(events: list[dict], known_devices: set[str] | None = None) -> np.ndarray:
    """Aggregate a list of events (one identity's window) into a (1, 14) vector in FEATURE_COLUMNS order."""
    known_devices = known_devices or set()
    if not events:
        return np.zeros((1, N_FEATURES), dtype=float)

    events = sorted(events, key=lambda e: e["ts"])
    times = [_parse_ts(e["ts"]) for e in events]
    first = times[0]
    hour_of_day = first.hour
    day_of_week = first.weekday()
    session_duration_mins = (times[-1] - first).total_seconds() / 60.0
    request_count = len(events)
    failed_auth_count = sum(1 for e in events if not e.get("success", True))
    new_device_flag = 1 if any(e.get("device_id") and e["device_id"] not in known_devices
                               for e in events) else 0
    privilege_esc_count = sum(
        1 for e in events
        if any(tok in str(e.get("command", "")).lower() for tok in _PRIV_TOKENS)
    )
    bytes_sent_mb = sum(e.get("bytes_out", 0) for e in events) / 1_000_000.0
    bytes_recv_mb = sum(e.get("bytes_in", 0) for e in events) / 1_000_000.0
    exfil_ratio = bytes_sent_mb / max(bytes_recv_mb, _EPS)
    unique_endpoints = len({e.get("dst_asset") for e in events if e.get("dst_asset")})
    cmd_entropy = command_entropy([e.get("command", "") for e in events])
    if len(times) > 1:
        deltas = [(times[i + 1] - times[i]).total_seconds() for i in range(len(times) - 1)]
        inter_event_timing_std = float(np.std(deltas))
    else:
        inter_event_timing_std = 0.0
    seen_ips = {e.get("src_ip") for e in events if e.get("src_ip")}
    lateral_hop_count = len(seen_ips) + unique_endpoints - 1

    vec = [
        hour_of_day, day_of_week, session_duration_mins, request_count, failed_auth_count,
        new_device_flag, privilege_esc_count, bytes_sent_mb, bytes_recv_mb, exfil_ratio,
        unique_endpoints, cmd_entropy, inter_event_timing_std, float(lateral_hop_count),
    ]
    return np.array(vec, dtype=float).reshape(1, N_FEATURES)
