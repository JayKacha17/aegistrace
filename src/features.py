"""Per-source feature extraction shared across training and real-time inference."""

from __future__ import annotations

import re

from .schema import NormalizedLog

_DOMESTIC_SUFFIXES = (", IN", "INDIA", "LOCAL", "UNKNOWN")
_OFF_HOURS_IST_UTC_HOURS = set(range(15, 24)) | set(range(0, 3))  # 20:30-08:30 IST

_ATTEMPT_RE = re.compile(r"(\d+)\s*(?:of\s*\d+|failed|attempts?)", re.IGNORECASE)
_RATE_RE = re.compile(r"(\d+)\s*requests?", re.IGNORECASE)
_ROWS_RE = re.compile(r"([\d,]+)\s*rows?", re.IGNORECASE)
_MB_RE = re.compile(r"([\d,.]+)\s*(mb|gb)", re.IGNORECASE)


def _is_off_hours(log: NormalizedLog) -> float:
    """Return 1.0 when event happens outside standard business hours (UTC/IST-aware)."""
    hour = log.timestamp.hour
    return 1.0 if (hour < 6 or hour >= 19) else 0.0


def _is_foreign_location(location: str) -> float:
    """Return 1.0 if location appears outside expected domestic offices."""
    upper = location.strip().upper()
    if not upper or upper == "UNKNOWN":
        return 0.0
    return 0.0 if any(upper.endswith(s) or s in upper for s in _DOMESTIC_SUFFIXES) else 1.0


def _status_level(status: str) -> float:
    """Encode textual status/severity into an ordinal numeric risk signal."""
    s = status.lower()
    if any(tok in s for tok in ("critical", "alert", "blocked")):
        return 2.0
    if any(tok in s for tok in ("warning", "failed", "404", "500", "denied")):
        return 1.0
    return 0.0


def extract_auth_features(log: NormalizedLog) -> list[float]:
    """Extract numeric behavioral features for login/auth anomaly detection."""
    details_l = log.details.lower()
    event_l = log.event.lower()
    status_l = log.status.lower()

    is_failed = 1.0 if ("fail" in event_l or "fail" in status_l) else 0.0
    match = _ATTEMPT_RE.search(log.details)
    failed_count = float(match.group(1)) if match else (1.0 if is_failed else 0.0)
    success_after_fail = 1.0 if ("success" in event_l and ("failure" in details_l or "multiple" in details_l)) else 0.0
    unusual_hint = 1.0 if any(tok in details_l for tok in ("unusual", "impossible", "mfa fatigue", "brute")) else 0.0

    return [
        float(log.timestamp.hour),
        _is_off_hours(log),
        _is_foreign_location(log.location),
        is_failed,
        failed_count,
        success_after_fail,
        unusual_hint,
    ]


def extract_cloud_features(log: NormalizedLog) -> list[float]:
    """Extract numeric & policy-impact features for cloud audit logs."""
    combined = f"{log.event} {log.status} {log.details}".lower()
    policy_or_iam = 1.0 if any(tok in combined for tok in ("policy", "iam", "role", "admin", "permission", "acl")) else 0.0
    made_public = 1.0 if any(tok in combined for tok in ("to public", "public", "0.0.0.0/0", "allusers")) else 0.0
    logging_tamper = 1.0 if any(tok in combined for tok in ("stop_logging", "delete_trail", "disable", "cloudtrail")) else 0.0

    return [
        _is_off_hours(log),
        _is_foreign_location(log.location),
        policy_or_iam,
        made_public,
        logging_tamper,
        _status_level(log.status),
    ]


def extract_database_features(log: NormalizedLog) -> list[float]:
    """Extract query volume, sensitivity, and timing features for database logs."""
    combined = f"{log.event} {log.status} {log.details}".lower()

    rows = 10.0
    row_match = _ROWS_RE.search(log.details)
    if row_match:
        rows = float(row_match.group(1).replace(",", ""))

    size_mb = 0.05
    mb_match = _MB_RE.search(log.details)
    if mb_match:
        val = float(mb_match.group(1).replace(",", ""))
        size_mb = val * 1024.0 if mb_match.group(2).lower() == "gb" else val

    is_select_star = 1.0 if "select *" in combined else 0.0
    is_sensitive_table = 1.0 if any(tok in combined for tok in ("pii", "customers", "payroll", "secrets", "credentials")) else 0.0
    is_bulk = 1.0 if any(tok in combined for tok in ("bulk_export", "dump", "export", "unload")) else 0.0

    return [
        _is_off_hours(log),
        rows,
        size_mb,
        is_select_star,
        is_sensitive_table,
        is_bulk,
        _status_level(log.status),
    ]


def extract_text_payload(log: NormalizedLog) -> str:
    """Build normalized text representation for Web and Endpoint NLP classifiers."""
    rate_hint = ""
    rate_match = _RATE_RE.search(log.details)
    if rate_match and int(rate_match.group(1)) >= 15:
        rate_hint = " high_request_burst"
    off_hours_hint = " off_hours" if _is_off_hours(log) > 0.5 else ""
    return f"event:{log.event} status:{log.status}{off_hours_hint}{rate_hint} details:{log.details}".lower()
