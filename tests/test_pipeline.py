"""End-to-end tests for multi-format parsing, explainability, lateral movement, history, and FastAPI."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.api import create_app
from src.correlator import CorrelationEngine
from src.models import MultiSourceDetector
from src.schema import normalize_raw_log, parse_and_normalize

DEMO_PATH = Path(__file__).resolve().parent.parent / "data" / "demo_logs.json"
MIXED_DEMO_PATH = Path(__file__).resolve().parent.parent / "data" / "mixed_format_logs.json"


def test_heterogeneous_field_normalization() -> None:
    raw = {
        "@timestamp": "2026-12-28T02:14:28Z",
        "log_source": "login",
        "username": "alice.dev",
        "clientIP": "198.51.100.7",
        "workstation": "WKSTN-901",
        "action": "login_failed",
        "outcome": "failed",
        "message": "Invalid password (attempt 5 of 5)",
    }
    norm = normalize_raw_log(raw)
    assert norm.source == "auth_logs"
    assert norm.user == "alice.dev"
    assert norm.ip == "198.51.100.7"
    assert norm.host == "WKSTN-901"
    assert norm.event == "login_failed"


def test_all_five_raw_formats_parse_and_normalize() -> None:
    plain = parse_and_normalize(
        '2026-12-28T02:14:01Z auth user=rohan.sharma src_ip=185.220.101.45 location="Moscow, RU" event=login_failed status=failed Invalid password (attempt 4 of 4)'
    )[0]
    assert plain.source == "auth_logs"
    assert plain.source_format == "plain_text"
    assert plain.user == "rohan.sharma"

    nginx = parse_and_normalize(
        '185.220.101.45 - anonymous [28/Dec/2026:02:10:04 +0000] "GET /admin HTTP/1.1" 404 512'
    )[0]
    assert nginx.source == "web_logs"
    assert nginx.source_format == "space_separated"

    xml_log = parse_and_normalize(
        '<Event><System><TimeCreated SystemTime="2026-12-28T02:18:15Z"/><Computer>WKSTN-042</Computer></System>'
        '<EventData><Data Name="TargetUserName">rohan.sharma</Data>'
        '<Data Name="CommandLine">powershell.exe -enc net localgroup Administrators rohan.sharma /add</Data></EventData></Event>'
    )[0]
    assert xml_log.source == "endpoint_logs"
    assert xml_log.source_format == "xml"

    nested_json = parse_and_normalize({
        "eventTime": "2026-12-28T02:21:09Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "s3_policy_change",
        "sourceIPAddress": "185.220.101.45",
        "status": "critical",
        "userIdentity": {"userName": "rohan.sharma"},
        "details": "Changed bucket 'company-customer-backups' access from PRIVATE to PUBLIC",
    })[0]
    assert nested_json.source == "cloud_logs"
    assert nested_json.source_format == "json"

    csv_log = parse_and_normalize(
        'timestamp,source,user,db_host,event,status,query\n'
        '2026-12-28T02:25:33Z,database_logs,rohan.sharma,PROD-DB-01,bulk_export,critical,"Query \'SELECT * FROM customers_pii\' exported 50,000 rows (450 MB)"'
    )[0]
    assert csv_log.source == "database_logs"
    assert csv_log.source_format == "csv"


def test_demo_attack_detection_explainability_and_benign_filtering() -> None:
    detector = MultiSourceDetector()
    detector.train()
    correlator = CorrelationEngine(window_minutes=30, min_sources=2)

    raw_logs = json.loads(DEMO_PATH.read_text(encoding="utf-8"))
    scored = [detector.score_log(normalize_raw_log(item)) for item in raw_logs]

    priya_scores = [s for s in scored if s.log.user == "priya.patel"]
    assert len(priya_scores) == 2
    assert all(not s.is_anomalous for s in priya_scores)

    rohan_or_anon = [s for s in scored if s.log.user != "priya.patel"]
    assert len(rohan_or_anon) == 6
    assert all(s.is_anomalous for s in rohan_or_anon)
    assert all(len(s.explanation_factors) >= 1 for s in rohan_or_anon)

    incidents = correlator.add_batch(scored)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity == "CRITICAL"
    assert inc.risk_score >= 90
    assert "Lateral Movement" in inc.detected_tactics
    assert len(inc.attack_path) >= 4
    assert inc.users == ["rohan.sharma"]
    assert inc.ips == ["185.220.101.45"]
    assert set(inc.hosts) == {"PROD-DB-01", "WKSTN-042"}


def test_single_source_anomaly_does_not_spam_incident() -> None:
    detector = MultiSourceDetector()
    detector.train()
    correlator = CorrelationEngine(window_minutes=30, min_sources=2)

    single = normalize_raw_log({
        "timestamp": "2026-12-28T02:10:04Z",
        "source": "web_logs",
        "user": "anonymous",
        "ip": "203.0.113.55",
        "event": "http_scan",
        "status": "404_not_found",
        "details": "Rapidly requested /admin, /wp-login (45 requests in 10s)",
    })
    scored = detector.score_log(single)
    assert scored.is_anomalous
    assert correlator.add_event(scored) == []


def test_fastapi_mixed_prioritization_history_feedback_and_retrain(tmp_path, monkeypatch) -> None:
    import src.api as api_mod

    monkeypatch.setattr(api_mod, "ARTIFACTS_PATH", tmp_path / "models.joblib")
    monkeypatch.setattr(api_mod, "FEEDBACK_DB_PATH", tmp_path / "feedback.db")

    app = create_app()
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert "Investigation History" in home.text

    mixed = client.post("/demo/run-mixed")
    assert mixed.status_code == 200
    mbody = mixed.json()
    assert mbody["processed"] == 11
    assert mbody["anomalies_detected"] == 9
    assert set(mbody["formats_seen"]) == {"plain_text", "space_separated", "xml", "json", "csv"}
    assert len(mbody["incidents"]) == 2
    assert mbody["incidents"][0]["risk_score"] > mbody["incidents"][1]["risk_score"]
    assert mbody["incidents"][0]["severity"] == "CRITICAL"
    assert "Lateral Movement" in mbody["incidents"][0]["detected_tactics"]

    # Investigation history persists even after a window reset via another demo run
    inc_id = mbody["incidents"][0]["id"]
    client.post(f"/incidents/{inc_id}/mitigate", json={"action": "Block IP 185.220.101.45 at the firewall."})
    client.post(f"/incidents/{inc_id}/feedback", json={"decision": "confirmed_threat"})

    client.post("/demo/run")  # resets active window, but SQLite history keeps earlier investigations
    history = client.get("/history").json()
    assert len(history) >= 2
    persisted = next(item for item in history if item["id"] == inc_id)
    assert persisted["feedback_status"] == "confirmed_threat"
    assert "Block IP 185.220.101.45 at the firewall." in persisted["mitigations_applied"]

    stream = client.get("/stream/state")
    assert stream.status_code == 200
    assert len(stream.json()["history"]) >= 2

    retrain = client.post("/retrain")
    assert retrain.status_code == 200
    assert retrain.json()["feedback_samples_used"] >= 7


def test_structured_csv_export_train_and_predict(tmp_path) -> None:
    from src.structured_pipeline import run_structured_train_and_predict

    s_dir = tmp_path / "structured"
    r_dir = tmp_path / "results"
    report = run_structured_train_and_predict(structured_dir=s_dir, results_dir=r_dir)

    assert len(report["structured_files"]) == 5
    for p in report["structured_files"].values():
        assert Path(p).exists()

    assert (r_dir / "predictions_all.csv").exists()
    assert (r_dir / "alerts_predicted.csv").exists()
    assert (r_dir / "non_alerts_predicted.csv").exists()
    assert (r_dir / "correlated_incidents.csv").exists()
    assert report["accuracy"] >= 0.90
    assert report["incidents_correlated"] >= 1
