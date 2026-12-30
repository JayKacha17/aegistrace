"""Canonical log schema and multi-source normalization utilities."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from .parsers import parse_raw_input

LogSource = Literal[
    "auth_logs",
    "web_logs",
    "endpoint_logs",
    "cloud_logs",
    "database_logs",
]

LOG_SOURCES: tuple[LogSource, ...] = (
    "auth_logs",
    "web_logs",
    "endpoint_logs",
    "cloud_logs",
    "database_logs",
)

_SOURCE_ALIASES: dict[str, LogSource] = {
    "auth": "auth_logs",
    "auth_logs": "auth_logs",
    "login": "auth_logs",
    "identity": "auth_logs",
    "web": "web_logs",
    "web_logs": "web_logs",
    "http": "web_logs",
    "nginx": "web_logs",
    "endpoint": "endpoint_logs",
    "endpoint_logs": "endpoint_logs",
    "computer": "endpoint_logs",
    "edr": "endpoint_logs",
    "sysmon": "endpoint_logs",
    "cloud": "cloud_logs",
    "cloud_logs": "cloud_logs",
    "aws": "cloud_logs",
    "azure": "cloud_logs",
    "cloudtrail": "cloud_logs",
    "database": "database_logs",
    "database_logs": "database_logs",
    "db": "database_logs",
    "sql": "database_logs",
}

_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "time", "@timestamp", "eventTime", "created_at", "SystemTime"),
    "source": ("source", "log_source", "log_type", "category", "eventSource"),
    "user": ("user", "username", "actor", "principal", "user_id", "userName", "TargetUserName", "userIdentity.userName"),
    "ip": ("ip", "src_ip", "clientIP", "client_ip", "remote_addr", "sourceIPAddress", "IpAddress"),
    "host": ("host", "hostname", "workstation", "instance_id", "server", "device", "Computer", "db_host"),
    "location": ("location", "geo", "country", "region", "awsRegion"),
    "event": ("event", "event_type", "action", "eventName"),
    "status": ("status", "outcome", "severity", "result", "http_status"),
    "details": ("details", "message", "msg", "command", "CommandLine", "query", "description"),
}


class NormalizedLog(BaseModel):
    """Unified log representation consumed by all AI detectors and the correlator."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime
    source: LogSource
    source_format: str = "json"
    user: str | None = None
    ip: str | None = None
    host: str | None = None
    location: str = "Unknown"
    event: str = "unknown"
    status: str = "normal"
    details: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)


class ExplanationFactor(BaseModel):
    """Individual ML feature or token signal contributing to a log's score."""

    factor: str
    value: str
    impact: Literal["high", "medium", "low"]


class ScoredLog(BaseModel):
    """A normalized log annotated with its per-source AI anomaly score."""

    log: NormalizedLog
    anomaly_score: float = Field(ge=0.0, le=1.0)
    is_anomalous: bool
    model_name: str
    reason: str
    explanation_factors: list[ExplanationFactor] = Field(default_factory=list)


def _first_present(raw: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Return the first non-empty value found among candidate alias keys."""
    for key in keys:
        val = raw.get(key)
        if val is not None and str(val).strip() != "":
            return val
    return None


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 strings or epoch timestamps into timezone-aware UTC datetimes."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def normalize_source(value: Any) -> LogSource:
    """Map heterogeneous source names to one of the 5 canonical log sources."""
    key = str(value or "").strip().lower()
    if key in _SOURCE_ALIASES:
        return _SOURCE_ALIASES[key]
    if "cloudtrail" in key or "amazonaws" in key or "s3" in key:
        return "cloud_logs"
    raise ValueError(f"Unsupported log source: {value!r}. Expected one of {LOG_SOURCES}")


def normalize_raw_log(raw: dict[str, Any]) -> NormalizedLog:
    """Normalize a parsed log dict from any of the 5 systems into canonical form."""
    raw_source = _first_present(raw, _FIELD_ALIASES["source"])
    source = normalize_source(raw_source)

    ts = parse_timestamp(_first_present(raw, _FIELD_ALIASES["timestamp"]))
    user = _first_present(raw, _FIELD_ALIASES["user"])
    ip = _first_present(raw, _FIELD_ALIASES["ip"])
    host = _first_present(raw, _FIELD_ALIASES["host"])
    location = _first_present(raw, _FIELD_ALIASES["location"]) or "Unknown"
    event = _first_present(raw, _FIELD_ALIASES["event"]) or "unknown"
    status = _first_present(raw, _FIELD_ALIASES["status"]) or "normal"
    details = _first_present(raw, _FIELD_ALIASES["details"]) or ""
    source_format = str(raw.get("_format") or "json")

    return NormalizedLog(
        id=str(raw.get("id") or uuid4().hex[:12]),
        timestamp=ts,
        source=source,
        source_format=source_format,
        user=str(user).strip() if user is not None else None,
        ip=str(ip).strip() if ip is not None else None,
        host=str(host).strip() if host is not None else None,
        location=str(location).strip(),
        event=str(event).strip(),
        status=str(status).strip(),
        details=str(details).strip(),
        raw=dict(raw),
    )


def parse_and_normalize(
    payload: str | dict[str, Any] | list[Any],
    default_source: str | None = None,
) -> list[NormalizedLog]:
    """Full 2-stage normalization: raw format parsing (JSON/XML/CSV/Nginx/Text) -> NormalizedLog."""
    parsed_dicts = parse_raw_input(payload, default_source=default_source)
    return [normalize_raw_log(item) for item in parsed_dicts]
