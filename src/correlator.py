"""Cross-source entity correlation graph, attack-path reconstruction, and risk scoring."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, Field

from .schema import ExplanationFactor, ScoredLog

SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

_STAGE_LABELS: dict[str, str] = {
    "web_logs": "1. Reconnaissance",
    "auth_logs": "2. Unusual Login / Takeover",
    "endpoint_logs": "3. Privilege Escalation",
    "cloud_logs": "4. Cloud Tampering",
    "database_logs": "5. Data Exfiltration",
}

_STAGE_ORDER: dict[str, int] = {
    "web_logs": 1,
    "auth_logs": 2,
    "endpoint_logs": 3,
    "cloud_logs": 4,
    "database_logs": 5,
}

_IGNORED_USERS = {"", "anonymous", "unknown", "guest", "none", "null"}
_BUCKET_RE = re.compile(r"bucket\s+'([^']+)'", re.IGNORECASE)
_LATERAL_TOKENS = ("psexec", "invoke-command", "wmic /node", "lateral_movement", "ssh ", "mstsc", "net use \\\\")


class AttackPathNode(BaseModel):
    """Node inside the reconstructed visual attack path."""

    kind: Literal["ip", "stage", "user", "host", "target"]
    label: str
    detail: str = ""


class TimelineStage(BaseModel):
    """Single chronological event inside a correlated multi-stage incident."""

    log_id: str
    timestamp: str
    source: str
    source_format: str = "json"
    stage: str
    event: str
    status: str
    anomaly_score: float
    summary: str
    details: str
    explanation_factors: list[ExplanationFactor] = Field(default_factory=list)
    raw: dict


class Incident(BaseModel):
    """Correlated multi-stage security incident synthesized from >=2 log sources."""

    id: str
    title: str
    summary: str
    risk_score: int = Field(ge=0, le=100)
    severity: SeverityLevel
    users: list[str]
    ips: list[str]
    hosts: list[str]
    sources_hit: list[str]
    detected_tactics: list[str] = Field(default_factory=list)
    attack_path: list[AttackPathNode] = Field(default_factory=list)
    timeline: list[TimelineStage]
    recommendations: list[str]
    feedback_status: Literal["open", "confirmed_threat", "false_positive"] = "open"
    mitigations_applied: list[str] = Field(default_factory=list)
    last_updated: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))


def _is_lateral_movement_event(scored: ScoredLog) -> bool:
    combined = f"{scored.log.event} {scored.log.details}".lower()
    return any(tok in combined for tok in _LATERAL_TOKENS)


def _stage_label_for_event(scored: ScoredLog) -> str:
    if scored.log.source == "endpoint_logs" and _is_lateral_movement_event(scored):
        return "3b. Lateral Movement"
    return _STAGE_LABELS.get(scored.log.source, scored.log.source)


def _entity_keys(scored: ScoredLog) -> list[str]:
    """Return non-trivial correlation pivot keys (user, ip, host) for an event."""
    keys: list[str] = []
    log = scored.log
    if log.user and log.user.strip().lower() not in _IGNORED_USERS:
        keys.append(f"user:{log.user.strip().lower()}")
    if log.ip and log.ip.strip():
        keys.append(f"ip:{log.ip.strip()}")
    if log.host and log.host.strip():
        keys.append(f"host:{log.host.strip().upper()}")
    return keys


def _severity_from_score(score: int) -> SeverityLevel:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _compute_risk_score(events: list[ScoredLog], lateral_detected: bool) -> int:
    """Combine per-stage peak anomaly scores and cross-source kill-chain breadth into 0-100."""
    by_source: dict[str, float] = {}
    for ev in events:
        src = ev.log.source
        by_source[src] = max(by_source.get(src, 0.0), ev.anomaly_score)

    if not by_source:
        return 0

    avg_peak = sum(by_source.values()) / len(by_source)
    stage_count = len(by_source)
    raw_score = (avg_peak * 56.0) + (stage_count * 8.0)
    has_impact = any(s in by_source for s in ("cloud_logs", "database_logs"))
    if stage_count >= 4 and has_impact:
        raw_score += 4.0
    elif lateral_detected and stage_count >= 3:
        raw_score += 3.0

    return max(1, min(100, round(raw_score)))


def _detect_tactics(events: list[ScoredLog], hosts: list[str]) -> list[str]:
    """Summarize high-level attack tactics observed across the correlated chain."""
    tactics: list[str] = []
    sources = {ev.log.source for ev in events}
    if "web_logs" in sources:
        tactics.append("Reconnaissance / Web Probe")
    if "auth_logs" in sources:
        tactics.append("Unusual Login Pattern")
    if "endpoint_logs" in sources:
        if any(not _is_lateral_movement_event(ev) for ev in events if ev.log.source == "endpoint_logs"):
            tactics.append("Privilege Escalation")
        if any(_is_lateral_movement_event(ev) for ev in events) or len(hosts) >= 2:
            tactics.append("Lateral Movement")
    elif len(hosts) >= 2:
        tactics.append("Lateral Movement")
    if "cloud_logs" in sources:
        tactics.append("Cloud Tampering")
    if "database_logs" in sources:
        tactics.append("Data Exfiltration")
    return tactics


def _build_attack_path(
    events: list[ScoredLog],
    users: list[str],
    ips: list[str],
    hosts: list[str],
) -> list[AttackPathNode]:
    """Construct an ordered node-by-node attack path for visual reconstruction."""
    nodes: list[AttackPathNode] = []
    seen: set[tuple[str, str]] = set()

    def add_node(kind: Literal["ip", "stage", "user", "host", "target"], label: str, detail: str = "") -> None:
        key = (kind, label)
        if key not in seen:
            seen.add(key)
            nodes.append(AttackPathNode(kind=kind, label=label, detail=detail))

    if ips:
        add_node("ip", ips[0], "External Origin")
    for ev in events:
        if ev.log.source == "web_logs":
            add_node("stage", "Web Recon", ev.log.event)
        elif ev.log.source == "auth_logs":
            if users:
                add_node("user", users[0], "Compromised Identity")
        elif ev.log.source == "endpoint_logs":
            if ev.log.host:
                add_node("host", ev.log.host, _stage_label_for_event(ev))
        elif ev.log.source == "cloud_logs":
            add_node("target", "Cloud Storage / IAM", ev.log.event)
        elif ev.log.source == "database_logs":
            target_label = ev.log.host or "Database"
            add_node("target", target_label, "Bulk Exfiltration")
    return nodes


def _build_recommendations(
    users: list[str],
    ips: list[str],
    hosts: list[str],
    events: list[ScoredLog],
) -> list[str]:
    """Generate concrete mitigation steps grounded in the correlated incident entities."""
    recs: list[str] = []
    for user in users:
        recs.append(f"Immediately disable account {user} and revoke active sessions.")
    for ip in ips:
        recs.append(f"Block IP {ip} at the firewall.")
    for ev in events:
        if ev.log.source == "cloud_logs" and "public" in ev.log.details.lower():
            m = _BUCKET_RE.search(ev.log.details)
            bucket = m.group(1) if m else "affected storage bucket"
            recs.append(f"Revert S3 bucket {bucket} back to PRIVATE.")
    for host in hosts:
        if not host.upper().startswith("PROD-DB"):
            recs.append(f"Isolate workstation {host} from the network.")
    if len(hosts) >= 2 or any(_is_lateral_movement_event(ev) for ev in events):
        recs.append("Audit lateral movement sessions and rotate privileged host credentials.")
    if not recs:
        recs.append("Review correlated alerts and rotate affected credentials.")
    return list(dict.fromkeys(recs))


def _build_title_and_summary(
    users: list[str],
    ips: list[str],
    hosts: list[str],
    sources_hit: list[str],
    tactics: list[str],
) -> tuple[str, str]:
    """Create a plain-English alert title and narrative summary."""
    has_auth = "auth_logs" in sources_hit
    has_db = "database_logs" in sources_hit
    has_cloud = "cloud_logs" in sources_hit
    if has_auth and (has_db or has_cloud):
        title = "Multi-Stage Account Takeover & Data Theft Detected"
    elif len(sources_hit) >= 3:
        title = "Coordinated Multi-Stage Cyberattack Detected"
    else:
        title = "Correlated Cross-System Threat Activity Detected"

    actor = users[0] if users else "an unknown actor"
    origin = f" from IP {ips[0]}" if ips else ""
    target = f" across hosts {', '.join(hosts)}" if hosts else ""
    summary = (
        f"Linked {len(sources_hit)} log sources for {actor}{origin}{target}. "
        f"Tactics observed: {', '.join(tactics)}."
    )
    return title, summary


class CorrelationEngine:
    """Sliding-window graph correlator connecting flagged anomalies across all 5 log sources."""

    def __init__(self, window_minutes: int = 30, min_sources: int = 2) -> None:
        self.window = timedelta(minutes=window_minutes)
        self.min_sources = min_sources
        self._flagged_events: list[ScoredLog] = []

    def reset(self) -> None:
        """Clear active correlation window state."""
        self._flagged_events.clear()

    def add_event(self, scored: ScoredLog) -> list[Incident]:
        """Add a scored log to the window and recompute active correlated incidents."""
        if scored.is_anomalous:
            self._flagged_events.append(scored)
            self._prune(scored.log.timestamp)
        return self.correlate()

    def add_batch(self, scored_logs: list[ScoredLog]) -> list[Incident]:
        """Ingest a batch of scored logs and return resulting correlated incidents."""
        for item in scored_logs:
            if item.is_anomalous:
                self._flagged_events.append(item)
        if self._flagged_events:
            latest_ts = max(ev.log.timestamp for ev in self._flagged_events)
            self._prune(latest_ts)
        return self.correlate()

    def _prune(self, reference_time) -> None:
        cutoff = reference_time - self.window
        self._flagged_events = [ev for ev in self._flagged_events if ev.log.timestamp >= cutoff]

    def correlate(self) -> list[Incident]:
        """Cluster flagged events into connected entity components and emit qualifying incidents."""
        events = sorted(self._flagged_events, key=lambda e: e.log.timestamp)
        n = len(events)
        if n == 0:
            return []

        parent = list(range(n))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        key_to_indices: dict[str, list[int]] = defaultdict(list)
        for idx, ev in enumerate(events):
            for key in _entity_keys(ev):
                key_to_indices[key].append(idx)

        for indices in key_to_indices.values():
            first = indices[0]
            for other in indices[1:]:
                if abs(events[other].log.timestamp - events[first].log.timestamp) <= self.window:
                    union(first, other)

        clusters: dict[int, list[ScoredLog]] = defaultdict(list)
        for idx, ev in enumerate(events):
            clusters[find(idx)].append(ev)

        incidents: list[Incident] = []
        for cluster_events in clusters.values():
            sources_hit = sorted(
                {ev.log.source for ev in cluster_events},
                key=lambda s: _STAGE_ORDER.get(s, 99),
            )
            if len(sources_hit) < self.min_sources:
                continue

            users = sorted({ev.log.user for ev in cluster_events if ev.log.user and ev.log.user.lower() not in _IGNORED_USERS})
            ips = sorted({ev.log.ip for ev in cluster_events if ev.log.ip})
            hosts = sorted({ev.log.host for ev in cluster_events if ev.log.host})

            tactics = _detect_tactics(cluster_events, hosts)
            lateral_detected = "Lateral Movement" in tactics
            risk_score = _compute_risk_score(cluster_events, lateral_detected)
            title, summary = _build_title_and_summary(users, ips, hosts, sources_hit, tactics)
            attack_path = _build_attack_path(cluster_events, users, ips, hosts)

            timeline = [
                TimelineStage(
                    log_id=ev.log.id,
                    timestamp=ev.log.timestamp.isoformat().replace("+00:00", "Z"),
                    source=ev.log.source,
                    source_format=ev.log.source_format,
                    stage=_stage_label_for_event(ev),
                    event=ev.log.event,
                    status=ev.log.status,
                    anomaly_score=ev.anomaly_score,
                    summary=ev.reason,
                    details=ev.log.details,
                    explanation_factors=ev.explanation_factors,
                    raw=ev.log.raw,
                )
                for ev in cluster_events
            ]

            stable_seed = "|".join(users + ips + [timeline[0].timestamp])
            incident_id = f"INC-{abs(hash(stable_seed)) % 1000000:06d}"

            incidents.append(
                Incident(
                    id=incident_id,
                    title=title,
                    summary=summary,
                    risk_score=risk_score,
                    severity=_severity_from_score(risk_score),
                    users=users,
                    ips=ips,
                    hosts=hosts,
                    sources_hit=sources_hit,
                    detected_tactics=tactics,
                    attack_path=attack_path,
                    timeline=timeline,
                    recommendations=_build_recommendations(users, ips, hosts, cluster_events),
                    last_updated=timeline[-1].timestamp,
                )
            )

        incidents.sort(key=lambda inc: inc.risk_score, reverse=True)
        return incidents
