"""Streams mixed-format logs into AegisTrace one-by-one to demonstrate real-time alerting."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

MIXED_PATH = Path(__file__).resolve().parent.parent / "data" / "mixed_format_logs.json"
API_URL = "http://127.0.0.1:8000/ingest/raw"


def main() -> None:
    entries = json.loads(MIXED_PATH.read_text(encoding="utf-8"))
    client = httpx.Client(trust_env=False, timeout=10.0)
    print(f"Streaming {len(entries)} heterogeneous logs to {API_URL}...\n")
    for idx, entry in enumerate(entries):
        res = client.post(
            API_URL,
            json={"payload": entry["payload"], "reset_window": idx == 0},
        )
        res.raise_for_status()
        data = res.json()
        scored = data["scored_logs"][0]
        flag = "ALERT  " if scored["is_anomalous"] else "NORMAL "
        print(
            f"[{idx + 1}/{len(entries)}] [{flag}] {scored['log']['source']:14s} "
            f"({scored['log']['source_format']:15s}) score={scored['anomaly_score']:.3f} "
            f"| active_incidents={len(data['incidents'])}"
        )
        time.sleep(1.2)


if __name__ == "__main__":
    main()
