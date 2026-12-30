"""SQLite persistence for investigation history, analyst feedback, and mitigations."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from .correlator import Incident
from .schema import NormalizedLog

FeedbackDecision = Literal["confirmed_threat", "false_positive"]


class FeedbackStore:
    """Stores investigation history, analyst labels, and applied mitigations in SQLite."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    label INTEGER NOT NULL,
                    log_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mitigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    incident_id TEXT PRIMARY KEY,
                    risk_score INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    feedback_status TEXT NOT NULL,
                    incident_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

    def upsert_incident(self, incident: Incident) -> Incident:
        """Persist or merge an incident into investigation history, preserving verdict/mitigations."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT incident_json FROM investigations WHERE incident_id = ?",
                (incident.id,),
            ).fetchone()
            if row:
                existing = Incident.model_validate_json(row[0])
                if incident.feedback_status == "open" and existing.feedback_status != "open":
                    incident.feedback_status = existing.feedback_status
                merged_mits = list(dict.fromkeys([*existing.mitigations_applied, *incident.mitigations_applied]))
                incident.mitigations_applied = merged_mits

            conn.execute(
                """
                INSERT INTO investigations (incident_id, risk_score, severity, title, feedback_status, incident_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    risk_score = excluded.risk_score,
                    severity = excluded.severity,
                    title = excluded.title,
                    feedback_status = excluded.feedback_status,
                    incident_json = excluded.incident_json,
                    updated_at = excluded.updated_at
                """,
                (
                    incident.id,
                    incident.risk_score,
                    incident.severity,
                    incident.title,
                    incident.feedback_status,
                    incident.model_dump_json(),
                    now,
                ),
            )
        return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        """Retrieve a single persisted incident by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT incident_json FROM investigations WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return Incident.model_validate_json(row[0]) if row else None

    def list_history(self, limit: int = 50) -> list[Incident]:
        """Return persisted past investigations ordered by most recently updated."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT incident_json FROM investigations ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [Incident.model_validate_json(r[0]) for r in rows]

    def record_feedback(
        self,
        incident_id: str,
        decision: FeedbackDecision,
        logs: list[NormalizedLog],
    ) -> int:
        """Persist analyst feedback for logs and update the stored investigation verdict."""
        label = 1 if decision == "confirmed_threat" else 0
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            for log in logs:
                conn.execute(
                    "INSERT INTO feedback (incident_id, decision, label, log_json, created_at) VALUES (?, ?, ?, ?, ?)",
                    (incident_id, decision, label, log.model_dump_json(), now),
                )
            row = conn.execute(
                "SELECT incident_json FROM investigations WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row:
                inc = Incident.model_validate_json(row[0])
                inc.feedback_status = decision
                conn.execute(
                    "UPDATE investigations SET feedback_status = ?, incident_json = ?, updated_at = ? WHERE incident_id = ?",
                    (decision, inc.model_dump_json(), now, incident_id),
                )
        return len(logs)

    def get_training_feedback(self) -> list[tuple[NormalizedLog, int]]:
        """Load all persisted analyst-labeled logs for model retraining."""
        with self._connect() as conn:
            rows = conn.execute("SELECT log_json, label FROM feedback").fetchall()
        return [(NormalizedLog.model_validate_json(row[0]), int(row[1])) for row in rows]

    def record_mitigation(self, incident_id: str, action: str) -> list[str]:
        """Log a containment action and update the persisted investigation record."""
        now = datetime.now(timezone.utc).isoformat()
        updated: list[str] = [action]
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO mitigations (incident_id, action, applied_at) VALUES (?, ?, ?)",
                (incident_id, action, now),
            )
            row = conn.execute(
                "SELECT incident_json FROM investigations WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row:
                inc = Incident.model_validate_json(row[0])
                if action not in inc.mitigations_applied:
                    inc.mitigations_applied.append(action)
                updated = list(inc.mitigations_applied)
                conn.execute(
                    "UPDATE investigations SET incident_json = ?, updated_at = ? WHERE incident_id = ?",
                    (inc.model_dump_json(), now, incident_id),
                )
        return updated

    def stats(self) -> dict[str, int]:
        """Return counts of feedback entries, persisted investigations, and mitigations."""
        with self._connect() as conn:
            total_fb = conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
            fp_count = conn.execute("SELECT COUNT(*) FROM feedback WHERE decision = 'false_positive'").fetchone()[0]
            tp_count = conn.execute("SELECT COUNT(*) FROM feedback WHERE decision = 'confirmed_threat'").fetchone()[0]
            mit_count = conn.execute("SELECT COUNT(*) FROM mitigations").fetchone()[0]
            inv_count = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        return {
            "total_feedback_logs": int(total_fb),
            "false_positives": int(fp_count),
            "confirmed_threats": int(tp_count),
            "mitigations_applied": int(mit_count),
            "investigations_saved": int(inv_count),
        }
