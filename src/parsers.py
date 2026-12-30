"""Multi-format raw log parsers (JSON, XML, CSV, Space-Separated Access Logs, Plain Text)."""

from __future__ import annotations

import csv
import io
import json
import re
import shlex
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

# Apache / Nginx Common or Combined Log Format:
# 185.220.101.45 - anonymous [28/Dec/2026:02:10:04 +0000] "GET /admin HTTP/1.1" 404 512
_NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status_code>\d{3})\s+(?P<bytes>\S+)(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?(?P<tail>.*)$'
)

_ISO_TS_RE = re.compile(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b')
_IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_KV_RE = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)=("[^"]*"|\'[^\']*\'|\S+)')

_SOURCE_HINTS: dict[str, tuple[str, ...]] = {
    "auth_logs": ("auth", "login", "ssh", "vpn", "password", "sso", "mfa"),
    "web_logs": ("web", "http", "nginx", "apache", "404", "500", "200_ok", "/admin", "sql"),
    "endpoint_logs": ("endpoint", "edr", "sysmon", "powershell", "cmd.exe", "process", "wkstn"),
    "cloud_logs": ("cloud", "aws", "azure", "s3", "iam", "bucket", "cloudtrail"),
    "database_logs": ("database", "db", "sql", "select ", "query", "rows", "table"),
}


def _flatten_dict(data: dict[str, Any], parent_key: str = "") -> dict[str, Any]:
    """Flatten nested JSON dictionaries (e.g. CloudTrail userIdentity.userName) while preserving top keys."""
    flat: dict[str, Any] = {}
    for key, val in data.items():
        new_key = f"{parent_key}.{key}" if parent_key else key
        if isinstance(val, dict):
            flat.update(_flatten_dict(val, new_key))
        else:
            flat[new_key] = val
            # Also expose leaf name if not already populated at top level
            flat.setdefault(key, val)
    return flat


def _infer_source_from_text(text: str, default_source: str | None = None) -> str:
    if default_source:
        return default_source
    lower = text.lower()
    for src, keywords in _SOURCE_HINTS.items():
        if any(kw in lower for kw in keywords):
            return src
    return "auth_logs"


def _parse_nginx_line(line: str, default_source: str | None = None) -> dict[str, Any] | None:
    m = _NGINX_RE.match(line.strip())
    if not m:
        return None
    raw_time = m.group("time")
    try:
        dt = datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
        ts = dt.isoformat().replace("+00:00", "Z")
    except ValueError:
        ts = raw_time

    code = int(m.group("status_code"))
    path = m.group("path")
    method = m.group("method")
    tail = (m.group("tail") or "").strip()
    user = None if m.group("user") == "-" else m.group("user")

    status_map = {404: "404_not_found", 403: "403_forbidden", 400: "400_bad_request", 500: "500_error", 200: "200_ok"}
    status = status_map.get(code, f"{code}_http")

    path_l = path.lower()
    if code in (404, 403) or any(tok in path_l for tok in ("/admin", "/wp-login", "/.env", "/api/config")):
        event = "http_scan"
    elif any(tok in path_l for tok in ("union", "select", "'", "--")):
        event = "sqli_attempt"
    else:
        event = "page_view"

    details = f"{method} {path} -> HTTP {code}" + (f" ({tail})" if tail else "")
    return {
        "timestamp": ts,
        "source": default_source or "web_logs",
        "user": user or "anonymous",
        "ip": m.group("ip"),
        "event": event,
        "status": status,
        "details": details,
        "_format": "space_separated",
        "_raw_line": line.strip(),
    }


def _parse_xml_payload(text: str, default_source: str | None = None) -> list[dict[str, Any]]:
    """Parse Windows Event / Sysmon XML or generic <Events>/<Event>/<log> XML into dicts."""
    root = ET.fromstring(text.strip())
    event_nodes = [root] if root.tag.endswith(("Event", "log")) else list(root)
    if not event_nodes:
        event_nodes = [root]

    records: list[dict[str, Any]] = []
    for node in event_nodes:
        rec: dict[str, Any] = {"_format": "xml", "_raw_line": ET.tostring(node, encoding="unicode")}
        for elem in node.iter():
            tag = elem.tag.split("}")[-1]
            if tag == "TimeCreated" and elem.attrib.get("SystemTime"):
                rec["timestamp"] = elem.attrib["SystemTime"]
            elif tag == "Data" and elem.attrib.get("Name"):
                rec[elem.attrib["Name"]] = (elem.text or "").strip()
            elif elem.text and elem.text.strip():
                rec.setdefault(tag, elem.text.strip())

        # Map common Windows/Sysmon tags into canonical-friendly fields
        if "CommandLine" in rec and "details" not in rec:
            rec["details"] = f"Executed: {rec['CommandLine']}"
        if "TargetUserName" in rec and "user" not in rec:
            rec["user"] = rec["TargetUserName"]
        if "User" in rec and "user" not in rec:
            rec["user"] = rec["User"]
        if "Computer" in rec and "host" not in rec:
            rec["host"] = rec["Computer"]
        if "IpAddress" in rec and "ip" not in rec:
            rec["ip"] = rec["IpAddress"]
        if "source" not in rec:
            rec["source"] = _infer_source_from_text(rec["_raw_line"], default_source or "endpoint_logs")
        if "event" not in rec:
            rec["event"] = "process_execution" if "CommandLine" in rec else rec.get("EventName", "xml_event")
        if "status" not in rec:
            cmd_l = str(rec.get("details", "")).lower()
            rec["status"] = "warning" if any(t in cmd_l for t in ("powershell", "-enc", "administrators", "vssadmin")) else "normal"
        records.append(rec)
    return records


def _parse_csv_payload(text: str, default_source: str | None = None) -> list[dict[str, Any]]:
    """Parse CSV log exports with header row into a list of dicts."""
    reader = csv.DictReader(io.StringIO(text.strip()))
    records: list[dict[str, Any]] = []
    for row in reader:
        cleaned = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
        if not cleaned:
            continue
        cleaned["_format"] = "csv"
        cleaned["_raw_line"] = ",".join(str(v or "") for v in cleaned.values())
        if "source" not in cleaned or not cleaned["source"]:
            cleaned["source"] = _infer_source_from_text(" ".join(str(v) for v in cleaned.values()), default_source)
        records.append(cleaned)
    return records


def _parse_plaintext_line(line: str, default_source: str | None = None) -> dict[str, Any]:
    """Parse plain-text syslog or key=value lines into a structured dict."""
    stripped = line.strip()
    rec: dict[str, Any] = {"_format": "plain_text", "_raw_line": stripped}

    ts_match = _ISO_TS_RE.search(stripped)
    if ts_match:
        rec["timestamp"] = ts_match.group(0)

    kv_matches = list(_KV_RE.finditer(stripped))
    for match in kv_matches:
        key = match.group(1).lower()
        val = match.group(2).strip("\"'")
        rec[key] = val

    if "ip" not in rec and "src_ip" not in rec:
        ip_match = _IPV4_RE.search(stripped)
        if ip_match:
            rec["ip"] = ip_match.group(0)

    # Extract trailing unstructured message after stripping timestamp and key=value tokens
    leftover = _ISO_TS_RE.sub("", stripped)
    leftover = _KV_RE.sub("", leftover).strip(" -|:")
    if leftover and "details" not in rec and "message" not in rec:
        # Remove leading source keyword token if present
        parts = leftover.split(None, 1)
        if parts and parts[0].lower() in ("auth", "web", "endpoint", "cloud", "database", "db"):
            rec.setdefault("source", parts[0].lower())
            leftover = parts[1] if len(parts) > 1 else ""
        if leftover:
            rec["details"] = leftover

    if "source" not in rec:
        rec["source"] = _infer_source_from_text(stripped, default_source)

    # Try tokenizing simple quoted messages if details still empty
    if not rec.get("details"):
        try:
            tokens = shlex.split(stripped)
            rec["details"] = " ".join(tokens)
        except ValueError:
            rec["details"] = stripped

    return rec


def parse_raw_input(
    payload: str | dict[str, Any] | list[Any],
    default_source: str | None = None,
) -> list[dict[str, Any]]:
    """Auto-detect format (JSON, XML, CSV, Space-Separated, Plain Text) and parse into dicts."""
    if isinstance(payload, dict):
        flat = _flatten_dict(payload)
        flat.setdefault("_format", "json")
        if default_source and "source" not in flat:
            flat["source"] = default_source
        return [flat]

    if isinstance(payload, list):
        out: list[dict[str, Any]] = []
        for item in payload:
            out.extend(parse_raw_input(item, default_source=default_source))
        return out

    if not isinstance(payload, str):
        raise ValueError(f"Unsupported log payload type: {type(payload).__name__}")

    text = payload.strip()
    if not text:
        return []

    # 1. JSON (object, array, or NDJSON)
    if text[0] in ("{", "["):
        try:
            parsed = json.loads(text)
            return parse_raw_input(parsed, default_source=default_source)
        except json.JSONDecodeError:
            pass

    # 2. XML (<Event> / <Events> / <log>)
    if text.startswith("<") and ">" in text:
        return _parse_xml_payload(text, default_source=default_source)

    # 3. CSV (multi-line with header containing commas & standard log columns)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) >= 2 and "," in lines[0]:
        header_cols = {c.strip().lower() for c in lines[0].split(",")}
        known_cols = {"timestamp", "time", "source", "user", "username", "ip", "host", "event", "query", "details"}
        if len(header_cols & known_cols) >= 2:
            return _parse_csv_payload(text, default_source=default_source)

    # 4. Line-by-line (NDJSON, Space-Separated Nginx/Apache, or Plain-Text / KV)
    records: list[dict[str, Any]] = []
    for line in lines:
        s = line.strip()
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                records.extend(parse_raw_input(obj, default_source=default_source))
                continue
            except json.JSONDecodeError:
                pass
        if s.startswith("<"):
            records.extend(_parse_xml_payload(s, default_source=default_source))
            continue
        nginx_rec = _parse_nginx_line(s, default_source=default_source)
        if nginx_rec is not None:
            records.append(nginx_rec)
        else:
            records.append(_parse_plaintext_line(s, default_source=default_source))
    return records
