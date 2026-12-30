"""CLI script to train and evaluate the 5-source AegisTrace AI models."""

from __future__ import annotations

import json
from pathlib import Path

from src.correlator import CorrelationEngine
from src.models import MultiSourceDetector
from src.schema import normalize_raw_log

BASE_DIR = Path(__file__).resolve().parent
ARTIFACTS_PATH = BASE_DIR / "artifacts" / "models.joblib"
DEMO_LOGS_PATH = BASE_DIR / "data" / "demo_logs.json"


def main() -> None:
    detector = MultiSourceDetector()
    counts = detector.train()
    saved_to = detector.save(ARTIFACTS_PATH)
    print(f"Trained 5-source models -> {saved_to}")
    print(f"Training sample counts: {counts}")

    raw_logs = json.loads(DEMO_LOGS_PATH.read_text(encoding="utf-8"))
    correlator = CorrelationEngine()
    scored = [detector.score_log(normalize_raw_log(item)) for item in raw_logs]
    incidents = correlator.add_batch(scored)

    print("\n--- Demo Log Scores ---")
    for s in scored:
        flag = "ANOMALY" if s.is_anomalous else "NORMAL "
        print(f"[{flag}] {s.log.source:14s} | user={str(s.log.user):12s} | score={s.anomaly_score:.3f} | {s.reason}")

    print(f"\n--- Correlated Incidents ({len(incidents)}) ---")
    for inc in incidents:
        print(f"{inc.id}: {inc.title} | Risk={inc.risk_score}/100 ({inc.severity})")
        print(f"  Entities: users={inc.users}, ips={inc.ips}, hosts={inc.hosts}")
        print(f"  Stages:   {[st.stage for st in inc.timeline]}")


if __name__ == "__main__":
    main()
