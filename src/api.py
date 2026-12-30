"""FastAPI backend serving multi-format normalization, real-time scoring, correlation, history, and feedback API."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .correlator import CorrelationEngine, Incident
from .feedback import FeedbackDecision, FeedbackStore
from .models import MultiSourceDetector
from .schema import NormalizedLog, ScoredLog, parse_and_normalize

BASE_DIR = Path(__file__).resolve().parent.parent
ARTIFACTS_PATH = BASE_DIR / "artifacts" / "models.joblib"
FEEDBACK_DB_PATH = BASE_DIR / "artifacts" / "feedback.db"
DEMO_LOGS_PATH = BASE_DIR / "data" / "demo_logs.json"
MIXED_DEMO_LOGS_PATH = BASE_DIR / "data" / "mixed_format_logs.json"
STATIC_DIR = BASE_DIR / "static"


class IngestRequest(BaseModel):
    logs: list[dict[str, Any] | str] = Field(min_length=1)
    default_source: str | None = None
    reset_window: bool = False


class RawIngestRequest(BaseModel):
    payload: str | dict[str, Any] | list[Any]
    default_source: str | None = None
    reset_window: bool = False


class FeedbackRequest(BaseModel):
    decision: FeedbackDecision


class MitigationRequest(BaseModel):
    action: str = Field(min_length=1)


class IngestResponse(BaseModel):
    processed: int
    anomalies_detected: int
    formats_seen: list[str]
    scored_logs: list[ScoredLog]
    incidents: list[Incident]


def create_app() -> FastAPI:
    """Construct and initialize the AegisTrace FastAPI application."""
    app = FastAPI(title="AegisTrace Threat Detection API", version="1.2.0")

    detector = MultiSourceDetector.load_or_train(ARTIFACTS_PATH)
    correlator = CorrelationEngine(window_minutes=30, min_sources=2)
    feedback_store = FeedbackStore(FEEDBACK_DB_PATH)

    recent_logs: list[ScoredLog] = []
    active_incidents: dict[str, Incident] = {}

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_dashboard() -> FileResponse:
        index = STATIC_DIR / "index.html"
        if not index.exists():
            raise HTTPException(status_code=404, detail="Dashboard UI not built yet.")
        return FileResponse(index)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "models_loaded": list(detector.trained_samples.keys()),
            "trained_samples": detector.trained_samples,
            "supported_formats": ["json", "xml", "csv", "space_separated", "plain_text"],
            "feedback_stats": feedback_store.stats(),
        }

    def _process_normalized(
        normalized_logs: list[NormalizedLog],
        reset_window: bool,
    ) -> IngestResponse:
        if reset_window:
            correlator.reset()
            recent_logs.clear()
            active_incidents.clear()

        scored_batch: list[ScoredLog] = []
        for norm in normalized_logs:
            scored = detector.score_log(norm)
            scored_batch.append(scored)
            recent_logs.append(scored)

        if len(recent_logs) > 500:
            del recent_logs[:-500]

        incidents = correlator.add_batch(scored_batch)
        for inc in incidents:
            persisted = feedback_store.upsert_incident(inc)
            active_incidents[persisted.id] = persisted

        sorted_incidents = sorted(active_incidents.values(), key=lambda i: i.risk_score, reverse=True)
        formats_seen = sorted({item.log.source_format for item in scored_batch})
        return IngestResponse(
            processed=len(scored_batch),
            anomalies_detected=sum(1 for item in scored_batch if item.is_anomalous),
            formats_seen=formats_seen,
            scored_logs=scored_batch,
            incidents=sorted_incidents,
        )

    @app.post("/ingest", response_model=IngestResponse)
    def ingest_logs(payload: IngestRequest) -> IngestResponse:
        try:
            normalized = parse_and_normalize(payload.logs, default_source=payload.default_source)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return _process_normalized(normalized, reset_window=payload.reset_window)

    @app.post("/ingest/raw", response_model=IngestResponse)
    def ingest_raw(payload: RawIngestRequest) -> IngestResponse:
        try:
            normalized = parse_and_normalize(payload.payload, default_source=payload.default_source)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not normalized:
            raise HTTPException(status_code=422, detail="No log entries could be parsed from payload.")
        return _process_normalized(normalized, reset_window=payload.reset_window)

    @app.post("/demo/run", response_model=IngestResponse)
    def run_demo() -> IngestResponse:
        if not DEMO_LOGS_PATH.exists():
            raise HTTPException(status_code=404, detail="demo_logs.json not found")
        raw_logs = json.loads(DEMO_LOGS_PATH.read_text(encoding="utf-8"))
        normalized = parse_and_normalize(raw_logs)
        return _process_normalized(normalized, reset_window=True)

    @app.post("/demo/run-mixed", response_model=IngestResponse)
    def run_mixed_demo() -> IngestResponse:
        if not MIXED_DEMO_LOGS_PATH.exists():
            raise HTTPException(status_code=404, detail="mixed_format_logs.json not found")
        entries = json.loads(MIXED_DEMO_LOGS_PATH.read_text(encoding="utf-8"))
        normalized: list[NormalizedLog] = []
        for entry in entries:
            normalized.extend(parse_and_normalize(entry["payload"]))
        return _process_normalized(normalized, reset_window=True)

    @app.get("/incidents", response_model=list[Incident])
    def list_incidents() -> list[Incident]:
        return sorted(active_incidents.values(), key=lambda i: i.risk_score, reverse=True)

    @app.get("/history", response_model=list[Incident])
    def list_investigation_history(limit: int = 50) -> list[Incident]:
        return feedback_store.list_history(limit=limit)

    @app.get("/stream/state")
    def stream_state() -> dict[str, Any]:
        return {
            "incidents": sorted(active_incidents.values(), key=lambda i: i.risk_score, reverse=True),
            "scored_logs": recent_logs[-100:],
            "history": feedback_store.list_history(limit=25),
            "feedback_stats": feedback_store.stats(),
        }

    @app.get("/logs", response_model=list[ScoredLog])
    def list_logs(source: str | None = None, anomalous_only: bool = False) -> list[ScoredLog]:
        items = recent_logs
        if source:
            items = [item for item in items if item.log.source == source]
        if anomalous_only:
            items = [item for item in items if item.is_anomalous]
        return list(reversed(items))

    @app.post("/incidents/{incident_id}/feedback")
    def submit_feedback(incident_id: str, payload: FeedbackRequest) -> dict[str, Any]:
        inc = active_incidents.get(incident_id) or feedback_store.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")

        logs_for_incident: list[NormalizedLog] = []
        stage_ids = {stage.log_id for stage in inc.timeline}
        for scored in recent_logs:
            if scored.log.id in stage_ids:
                logs_for_incident.append(scored.log)
        # Fallback if updating a historical incident after window reset/restart
        if not logs_for_incident:
            for st in inc.timeline:
                if st.raw:
                    try:
                        logs_for_incident.extend(parse_and_normalize(st.raw))
                    except Exception:
                        pass

        saved_count = feedback_store.record_feedback(incident_id, payload.decision, logs_for_incident)
        inc.feedback_status = payload.decision
        if incident_id in active_incidents:
            active_incidents[incident_id].feedback_status = payload.decision
        return {
            "incident_id": incident_id,
            "decision": payload.decision,
            "logs_recorded": saved_count,
        }

    @app.post("/incidents/{incident_id}/mitigate")
    def apply_mitigation(incident_id: str, payload: MitigationRequest) -> dict[str, Any]:
        inc = active_incidents.get(incident_id) or feedback_store.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
        updated = feedback_store.record_mitigation(incident_id, payload.action)
        inc.mitigations_applied = updated
        if incident_id in active_incidents:
            active_incidents[incident_id].mitigations_applied = updated
        return {"incident_id": incident_id, "mitigations_applied": updated}

    @app.post("/retrain")
    def retrain_models() -> dict[str, Any]:
        feedback_rows = feedback_store.get_training_feedback()
        counts = detector.train(extra_feedback=feedback_rows)
        detector.save(ARTIFACTS_PATH)
        return {
            "status": "retrained",
            "feedback_samples_used": len(feedback_rows),
            "trained_samples": counts,
        }

    return app


app = create_app()
