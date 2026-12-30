"""Build a Microsoft PowerPoint-compatible 16:9 .pptx using default.pptx as the base package."""

from __future__ import annotations

import posixpath
import zipfile
from html import escape
from pathlib import Path
from xml.etree import ElementTree as ET

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_PPTX = BASE_DIR / ".venv" / "Lib" / "site-packages" / "pptx" / "templates" / "default.pptx"
OUT_PATH = BASE_DIR / "AegisTrace_Presentation.pptx"

EMU_PER_INCH = 914400
SLIDE_W = 12192000  # 13.333 in (16:9)
SLIDE_H = 6858000   # 7.5 in

BG = "0B0F17"
PANEL = "121826"
PANEL_ALT = "172033"
ROW_ALT = "0E1420"
BORDER = "283652"
TEXT = "E6EDF7"
MUTED = "94A3B8"
ACCENT = "38BDF8"
VIOLET = "A855F7"
CRITICAL = "EF4444"
HIGH = "F97316"
OK = "22C55E"
FONT = "Segoe UI"


def _emu(inches: float) -> int:
    return int(round(inches * EMU_PER_INCH))


def _run_xml(text: str, size_pt: float, color: str = TEXT, bold: bool = False) -> str:
    b_attr = ' b="1"' if bold else ""
    return (
        f'<a:r><a:rPr lang="en-US" sz="{int(size_pt * 100)}"{b_attr} dirty="0">'
        f'<a:solidFill><a:srgbClr val="{color}"/></a:solidFill>'
        f'<a:latin typeface="{FONT}"/><a:ea typeface="{FONT}"/><a:cs typeface="{FONT}"/>'
        f'</a:rPr><a:t>{escape(text)}</a:t></a:r>'
    )


def _para_xml(runs_xml: str, align: str = "l", space_before_pt: float = 0) -> str:
    sb = f'<a:spcBef><a:spcPts val="{int(space_before_pt * 100)}"/></a:spcBef>' if space_before_pt > 0 else ""
    return f'<a:p><a:pPr algn="{align}">{sb}</a:pPr>{runs_xml}<a:endParaRPr lang="en-US" dirty="0"/></a:p>'


def _shape_xml(
    sp_id: int,
    name: str,
    left: float,
    top: float,
    width: float,
    height: float,
    paragraphs_xml: str,
    prst: str = "rect",
    fill_hex: str | None = None,
    border_hex: str | None = None,
    anchor: str = "t",
    adj: int | None = None,
    margins_in: tuple[float, float, float, float] = (0.18, 0.14, 0.18, 0.12),
) -> str:
    av = f'<a:avLst><a:gd name="adj" fmla="val {adj}"/></a:avLst>' if adj is not None else "<a:avLst/>"
    fill_xml = f'<a:solidFill><a:srgbClr val="{fill_hex}"/></a:solidFill>' if fill_hex else "<a:noFill/>"
    line_xml = (
        f'<a:ln w="12700"><a:solidFill><a:srgbClr val="{border_hex}"/></a:solidFill></a:ln>'
        if border_hex
        else '<a:ln><a:noFill/></a:ln>'
    )
    ml, mt, mr, mb = (_emu(v) for v in margins_in)
    return (
        f'<p:sp>'
        f'<p:nvSpPr><p:cNvPr id="{sp_id}" name="{escape(name)}"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
        f'<p:spPr>'
        f'<a:xfrm><a:off x="{_emu(left)}" y="{_emu(top)}"/><a:ext cx="{_emu(width)}" cy="{_emu(height)}"/></a:xfrm>'
        f'<a:prstGeom prst="{prst}">{av}</a:prstGeom>'
        f'{fill_xml}{line_xml}'
        f'</p:spPr>'
        f'<p:txBody>'
        f'<a:bodyPr wrap="square" anchor="{anchor}" lIns="{ml}" tIns="{mt}" rIns="{mr}" bIns="{mb}"/>'
        f'<a:lstStyle/>'
        f'{paragraphs_xml}'
        f'</p:txBody>'
        f'</p:sp>'
    )


def _card_xml(
    sp_id: int,
    left: float,
    top: float,
    width: float,
    height: float,
    title: str = "",
    bullets: list[str] | None = None,
    accent: str = ACCENT,
    fill_hex: str = PANEL,
    body_size: float = 11.5,
) -> str:
    paras: list[str] = []
    if title:
        paras.append(_para_xml(_run_xml(title, 13.5, accent, bold=True)))
    for item in bullets or []:
        prefix = "" if item.startswith(("→", "1.", "2.", "3.", "4.", "5.")) else "•  "
        paras.append(_para_xml(_run_xml(f"{prefix}{item}", body_size, TEXT), space_before_pt=5))
    if not paras:
        paras.append(_para_xml(""))
    return _shape_xml(
        sp_id=sp_id,
        name=f"Card_{sp_id}",
        left=left,
        top=top,
        width=width,
        height=height,
        paragraphs_xml="".join(paras),
        prst="roundRect",
        fill_hex=fill_hex,
        border_hex=BORDER,
        adj=4000,
    )


def _table_xml(
    sp_id: int,
    left: float,
    top: float,
    width: float,
    height: float,
    headers: list[str],
    rows: list[list[str]],
    col_widths: list[float],
) -> str:
    n_rows = len(rows) + 1
    row_h = _emu(height) // n_rows
    grid_cols = "".join(f'<a:gridCol w="{_emu(w)}"/>' for w in col_widths)

    def cell_xml(text: str, bg_hex: str, fg_hex: str, bold: bool, sz: float) -> str:
        borders = "".join(
            f'<a:ln{side} w="6350"><a:solidFill><a:srgbClr val="{BORDER}"/></a:solidFill></a:ln{side}>'
            for side in ("L", "R", "T", "B")
        )
        return (
            f'<a:tc>'
            f'<a:txBody><a:bodyPr wrap="square" anchor="ctr" lIns="91440" rIns="91440" tIns="54864" bIns="54864"/>'
            f'<a:lstStyle/>{_para_xml(_run_xml(text, sz, fg_hex, bold=bold))}</a:txBody>'
            f'<a:tcPr anchor="ctr">{borders}<a:solidFill><a:srgbClr val="{bg_hex}"/></a:solidFill></a:tcPr>'
            f'</a:tc>'
        )

    tr_list = [
        f'<a:tr h="{row_h}">' + "".join(cell_xml(h, PANEL_ALT, ACCENT, True, 11.0) for h in headers) + "</a:tr>"
    ]
    for idx, row in enumerate(rows, start=1):
        bg = PANEL if idx % 2 == 1 else ROW_ALT
        tr_list.append(
            f'<a:tr h="{row_h}">' + "".join(cell_xml(val, bg, TEXT, False, 10.0) for val in row) + "</a:tr>"
        )

    return (
        f'<p:graphicFrame>'
        f'<p:nvGraphicFramePr><p:cNvPr id="{sp_id}" name="Table_{sp_id}"/><p:cNvGraphicFramePr><a:graphicFrameLocks noGrp="1"/></p:cNvGraphicFramePr><p:nvPr/></p:nvGraphicFramePr>'
        f'<p:xfrm><a:off x="{_emu(left)}" y="{_emu(top)}"/><a:ext cx="{_emu(width)}" cy="{_emu(height)}"/></p:xfrm>'
        f'<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table">'
        f'<a:tbl><a:tblPr firstRow="1" bandRow="1"/><a:tblGrid>{grid_cols}</a:tblGrid>{"".join(tr_list)}</a:tbl>'
        f'</a:graphicData></a:graphic>'
        f'</p:graphicFrame>'
    )


def _header_shapes(title: str, subtitle: str, page_num: int, next_id: list[int]) -> str:
    def nid() -> int:
        val = next_id[0]
        next_id[0] += 1
        return val

    top_bar = _shape_xml(
        nid(), "TopBar", 0, 0, 13.333, 0.08, _para_xml(""),
        fill_hex=ACCENT, margins_in=(0, 0, 0, 0),
    )
    hdr_text = _para_xml(_run_xml(title, 23, TEXT, bold=True)) + _para_xml(_run_xml(subtitle, 12, MUTED), space_before_pt=2)
    hdr = _shape_xml(nid(), "Header", 0.55, 0.22, 12.2, 0.95, hdr_text, margins_in=(0.05, 0.04, 0.05, 0.02))
    ftr = _shape_xml(
        nid(), "Footer", 0.6, 7.08, 12.1, 0.3,
        _para_xml(_run_xml(f"AegisTrace  |  HackCrypt 2.0 PS-01  |  Slide {page_num} / 10", 9.5, MUTED), align="r"),
        margins_in=(0, 0, 0, 0),
    )
    return top_bar + hdr + ftr


def _wrap_slide(shapes_xml: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
        '<p:cSld>'
        f'<p:bg><p:bgPr><a:solidFill><a:srgbClr val="{BG}"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>'
        '<p:spTree>'
        '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>'
        f'{shapes_xml}'
        '</p:spTree>'
        '</p:cSld>'
        '<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr>'
        '</p:sld>'
    )


def _build_slides() -> list[str]:
    slides: list[str] = []

    # Slide 1: Cover
    s1 = [
        _shape_xml(2, "TopBar", 0, 0, 13.333, 0.12, _para_xml(""), fill_hex=ACCENT, margins_in=(0, 0, 0, 0)),
        _shape_xml(
            3, "Badge", 0.8, 1.05, 4.2, 0.45,
            _para_xml(_run_xml("HACKCRYPT 2.0  //  PS-01 CYBERSECURITY", 11.5, ACCENT, bold=True)),
            prst="roundRect", fill_hex=PANEL_ALT, border_hex=BORDER, anchor="ctr", adj=8000,
        ),
        _shape_xml(
            4, "Title", 0.8, 1.75, 11.7, 2.5,
            _para_xml(_run_xml("AegisTrace", 46, TEXT, bold=True))
            + _para_xml(_run_xml("Intelligent Multi-Stage Cyberattack Detection & Automated Threat Correlation", 21, ACCENT), space_before_pt=8)
            + _para_xml(_run_xml("Architecture of models & agents, data selection & rationale, and the exact mathematical basis of alerts, risk scores, and reasoning.", 13.5, MUTED), space_before_pt=14),
        ),
    ]
    kpis = [
        ("5 Log Sources", ["Identity, Web, Endpoint, Cloud, DB"], ACCENT),
        ("5 Format Parsers", ["Plain Text, Nginx, XML, JSON, CSV"], VIOLET),
        ("5 Specialized Models", ["3 Isolation Forests + 2 NLP Models"], OK),
        ("0-100 Risk Score", ["Cross-Source Correlation + Reasoning"], CRITICAL),
    ]
    for i, (h, b, c) in enumerate(kpis):
        s1.append(_card_xml(5 + i, 0.8 + i * 3.0, 4.95, 2.8, 1.45, title=h, bullets=b, accent=c, body_size=11))
    slides.append(_wrap_slide("".join(s1)))

    # Slide 2: Problem & Model Strategy
    nid = [10]
    s2 = _header_shapes("1. The Core Problem: Disconnected Security Guards", "Why single-source alerts fail and why AegisTrace pairs 5 specialized models with a graph correlator", 2, nid)
    s2 += _card_xml(
        2, 0.6, 1.35, 5.9, 5.45,
        title="The '5 Security Guards' Challenge",
        bullets=[
            "Organizations collect separate logs across Identity, Web, Endpoint, Cloud, and Databases.",
            "Each guard writes in a different format: Plain Text, Space-Separated Access Logs, Sysmon XML, Nested JSON, and CSV.",
            "Traditional tools alert per isolated log—causing alert fatigue while missing coordinated multi-stage attacks.",
            "Example Attack Chain: Web scan (anonymous) -> Brute-force login (rohan.sharma) -> PowerShell escalation -> Lateral movement (PsExec) -> Public S3 leak -> 450 MB PII export.",
        ],
        accent=HIGH, body_size=12,
    )
    s2 += _card_xml(
        3, 6.8, 1.35, 5.9, 2.6,
        title="Why 5 Specialized ML Models (Not 1 Giant Model)?",
        bullets=[
            "Numeric telemetry (DB row counts, login hours) has a totally different shape from raw command strings (PowerShell, SQLi URLs).",
            "Unsupervised models learn normal baselines where labeled zero-day attack data is scarce.",
        ],
        accent=ACCENT, body_size=11.5,
    )
    s2 += _card_xml(
        4, 6.8, 4.2, 5.9, 2.6,
        title="Why Fast Models & Deterministic Agents (Not LLM-per-Log)?",
        bullets=[
            "Production SOCs ingest thousands of logs/sec; calling an LLM on every raw log is too slow and expensive.",
            "AegisTrace runs millisecond ML scoring + deterministic correlation & Z/TF-IDF explainability on every log.",
        ],
        accent=VIOLET, body_size=11.5,
    )
    slides.append(_wrap_slide(s2))

    # Slide 3: End-to-End Architecture
    nid = [20]
    s3 = _header_shapes("2. End-to-End AI & Agent Architecture", "From heterogeneous raw logs to prioritized, explainable multi-stage incidents", 3, nid)
    stages = [
        ("Stage 1: Format Parsers\n(src/parsers.py)", ["Auto-detects format:", "Plain Text KV", "Space-Sep Nginx", "Sysmon XML", "Nested JSON & CSV"], ACCENT),
        ("Stage 2: Normalizer\n(src/schema.py)", ["Maps field aliases:", "ip, user, host", "UTC timestamp", "Canonical source", "NormalizedLog"], VIOLET),
        ("Stage 3: 5 AI Models\n(src/models.py)", ["Per-source scorers:", "3 Isolation Forests", "2 TF-IDF + LogReg", "Score 0.0 - 1.0", "Z & Token Explain"], OK),
        ("Stage 4: Correlator\n(src/correlator.py)", ["30-min Union-Find:", "Links user/ip/host", "Gate: >=2 sources", "Lateral Movement", "0-100 Risk Score"], HIGH),
        ("Stage 5: SOC & Loop\n(api.py + feedback.py)", ["Action & History:", "Attack-Path Graph", "SQLite History", "Mitigations", "POST /retrain"], CRITICAL),
    ]
    for i, (st_title, st_bullets, col) in enumerate(stages):
        x = 0.5 + i * 2.52
        s3 += _card_xml(2 + i, x, 1.4, 2.28, 3.4, title=st_title, bullets=st_bullets, accent=col, body_size=10.5)
        if i < 4:
            s3 += _shape_xml(10 + i, f"Arr_{i}", x + 2.28, 2.8, 0.24, 0.5, _para_xml(_run_xml("->", 14, ACCENT, bold=True), align="ctr"), margins_in=(0, 0, 0, 0))
    s3 += _card_xml(
        15, 0.5, 5.08, 12.3, 1.75,
        title="How Models & Pipeline Agents Divide the Work",
        bullets=[
            "ML Models (5): Score individual logs for behavioral outliers (CalibratedIsolationModel) or malicious text patterns (NumpyTfidfLogisticClassifier).",
            "Pipeline Agents (Deterministic Modules): Ingestion Parser, Schema Normalizer, Union-Find Correlation Engine, and SQLite Feedback/History Store run with deterministic latency and full auditability.",
        ],
        accent=ACCENT, fill_hex=PANEL_ALT, body_size=11.5,
    )
    slides.append(_wrap_slide(s3))

    # Slide 4: Multi-Format Normalization
    nid = [20]
    s4 = _header_shapes("3. Multi-Format Ingestion & Normalization", "How 5 completely different log styles unify into one canonical NormalizedLog", 4, nid)
    s4 += _table_xml(
        2, 0.6, 1.35, 12.1, 3.45,
        headers=["Guard / Source", "Real-World Format", "Raw Input Example", "Extracted Canonical Fields"],
        rows=[
            ["auth_logs", "Plain Text KV", "2026-12-28T02:14:01Z auth user=rohan.sharma src_ip=185.220.101.45 ...", "user='rohan.sharma', ip='185.220.101.45', event='login_failed'"],
            ["web_logs", "Space-Sep Nginx", "185.220.101.45 - anonymous [28/Dec/2026:02:10:04 +0000] \"GET /admin\" 404 512", "ip='185.220.101.45', status='404_not_found', event='http_scan'"],
            ["endpoint_logs", "Sysmon / Win XML", "<Event><Computer>WKSTN-042</Computer><Data Name='CommandLine'>psexec...</Data></Event>", "host='WKSTN-042', user='rohan.sharma', details='Executed: psexec...'"],
            ["cloud_logs", "Nested CloudTrail", "{\"eventSource\":\"s3.amazonaws.com\",\"userIdentity\":{\"userName\":\"rohan.sharma\"}}", "Flattens nested keys -> user='rohan.sharma', ip='185.220.101.45'"],
            ["database_logs", "CSV Audit Export", "timestamp,source,user,db_host,event,status,query -> ...,PROD-DB-01,bulk_export,...", "host='PROD-DB-01', user='rohan.sharma', event='bulk_export'"],
        ],
        col_widths=[1.45, 1.95, 4.95, 3.75],
    )
    s4 += _card_xml(
        3, 0.6, 5.05, 12.1, 1.75,
        title="Why Normalization Must Happen First",
        bullets=[
            "Field Aliasing (_FIELD_ALIASES): Unifies src_ip / clientIP / remote_addr / sourceIPAddress -> ip, and TargetUserName / userIdentity.userName -> user.",
            "Enables Cross-System Correlation: Unified ip, user, and host keys let anonymous web scans connect to rohan.sharma's login, endpoint, cloud, and DB activity.",
        ],
        accent=VIOLET, fill_hex=PANEL_ALT, body_size=11.5,
    )
    slides.append(_wrap_slide(s4))

    # Slide 5: Unsupervised Models
    nid = [20]
    s5 = _header_shapes("4. Unsupervised Behavioral Models (Auth, Cloud, Database)", "CalibratedIsolationModel: Standardized Isolation Forest + Baseline Z-Deviation", 5, nid)
    s5 += _table_xml(
        2, 0.6, 1.35, 12.1, 2.75,
        headers=["Source", "Training Data Used", "Why This Data & Model?", "Extracted Numeric Features (src/features.py)"],
        rows=[
            ["auth_logs", "350 normal login rows\n(incl. 10% early/late domestic VPN)", "Learns normal hours & domestic IPs; detects brute-force & foreign takeovers without labeled attacks.", "login_hour_utc, off_hours_flag, foreign_location_flag, failed_login_flag, failed_attempt_count, success_after_failures, suspicious_auth_context"],
            ["cloud_logs", "300 normal AWS/Azure API rows\n(s3_get_object, ec2_describe)", "Cloud sabotage (PUBLIC S3 flips, disabled logging) is rare; flags any sudden policy deviation.", "off_hours_flag, foreign_location_flag, policy_or_iam_change, bucket_made_public, logging_tamper_flag, status_severity_level"],
            ["database_logs", "300 normal query rows\n(incl. 2,400-row / 4.2 MB finance jobs)", "Learns normal query sizes & scheduled reports so finance jobs don't false-alarm while 50k-row PII dumps score >100 sigma.", "off_hours_flag, rows_returned, export_volume_mb, select_star_flag, sensitive_table_flag, bulk_export_flag, status_severity_level"],
        ],
        col_widths=[1.35, 2.8, 3.65, 4.3],
    )
    s5 += _card_xml(
        3, 0.6, 4.35, 5.9, 2.45,
        title="How CalibratedIsolationModel Scores (0.0 - 1.0)",
        bullets=[
            "1. Standardize features: z = (x - mean) / max(std, 0.25) so rare 0->1 flags register clearly.",
            "2. Isolation Forest (150 trees, subsample 256): shorter average path length = easier to isolate = higher anomaly.",
            "3. Combine tree score (p_iforest) + RMS Z-deviation (p_zdev) via Noisy-OR: 1 - (1 - p_iforest)(1 - p_zdev).",
        ],
        accent=ACCENT, body_size=11,
    )
    s5 += _card_xml(
        4, 6.8, 4.35, 5.9, 2.45,
        title="Why Combine Isolation Forest + Z-Deviation?",
        bullets=[
            "Pure Isolation Forests only split on features that vary inside normal baseline data.",
            "Pairing tree depth with Z-deviation guarantees previously constant-zero flags (e.g., bucket_made_public=1) immediately push the score near 1.00.",
        ],
        accent=OK, body_size=11.5,
    )
    slides.append(_wrap_slide(s5))

    # Slide 6: Supervised NLP Models
    nid = [20]
    s6 = _header_shapes("5. Supervised NLP Classifiers (Web & Endpoint)", "NumpyTfidfLogisticClassifier: Word + Character N-Gram TF-IDF & Balanced Logistic Regression", 6, nid)
    s6 += _table_xml(
        2, 0.6, 1.35, 12.1, 2.25,
        headers=["Source", "Training Data Used", "Tokenization & Classifier Design", "Attack Patterns Learned"],
        rows=[
            ["web_logs", "430 labeled rows\n(250 normal 200_ok + 180 web attacks)", "Word (1,2)-grams + Char (3,4)-grams TF-IDF + L2-regularized balanced Logistic Regression", "Directory scans (/admin, /.env, high_request_burst), SQLi (' OR 1=1-- UNION SELECT), XSS (<script>), path traversal (../)"],
            ["endpoint_logs", "430 labeled rows\n(250 normal dev/office + 180 attacks)", "Word (1,2)-grams TF-IDF + L2-regularized balanced Logistic Regression", "Encoded PowerShell (-enc), net localgroup Administrators, Lateral Movement (psexec, Invoke-Command, wmic /node, ssh), vssadmin, lsass"],
        ],
        col_widths=[1.45, 2.45, 3.7, 4.5],
    )
    s6 += _card_xml(
        3, 0.6, 3.9, 5.9, 2.85,
        title="Why Supervised NLP Works Best Here",
        bullets=[
            "Web URLs and endpoint commands are unstructured text strings rather than fixed numeric columns.",
            "Character 3-4 n-grams catch obfuscated SQLi/XSS syntax ('--', '<script>', '../') even in unseen paths.",
            "Class-balanced sample weighting prevents normal traffic from drowning out rare attack commands.",
        ],
        accent=VIOLET, body_size=11.5,
    )
    s6 += _card_xml(
        4, 6.8, 3.9, 5.9, 2.85,
        title="From Prototype Data to Open-Source Datasets",
        bullets=[
            "Prototype trains on realistic synthetic + MITRE-aligned attack strings (src/data_generator.py) & structured CSVs.",
            "Production upgrade: feed CSIC 2010 / CICIDS (Web), OTRF Mordor Sysmon (Endpoint), LANL / CERT (Auth), and CloudTrail logs into train_from_dataset().",
        ],
        accent=ACCENT, body_size=11.5,
    )
    slides.append(_wrap_slide(s6))

    # Slide 7: Basis of Results
    nid = [20]
    s7 = _header_shapes("6. Basis of Results: Scoring, Explainability & Correlation", "Exact mathematical and logical rules generating alerts, risk scores, and reasoning", 7, nid)
    s7 += _card_xml(
        2, 0.6, 1.35, 3.85, 5.35,
        title="1. Per-Log Alert Basis",
        bullets=[
            "Every model outputs anomaly_score in [0.0, 1.0].",
            "Threshold rule: score >= 0.60 -> ALERT; < 0.60 -> NON_ALERT.",
            "priya.patel scores 0.066-0.368 (NON_ALERT); rohan.sharma scores 0.673-1.000 (ALERT).",
            "Reasoning combines _explain_score + mathematical top_ai_factors (feature Z-scores or TF-IDF token weights).",
        ],
        accent=OK, body_size=11.5,
    )
    s7 += _card_xml(
        3, 4.75, 1.35, 3.85, 5.35,
        title="2. Cross-Source Correlation",
        bullets=[
            "Sliding Window: 30 minutes across active anomalies.",
            "Union-Find Graph connects events sharing user, ip, or host (ignoring 'anonymous').",
            "Bridges gaps: Web scan (IP) -> Login (IP + User) -> Endpoint/Cloud/DB (User + Host).",
            "Anti-Fatigue Gate: min_sources >= 2 required to raise a correlated Incident.",
        ],
        accent=ACCENT, body_size=11.5,
    )
    s7 += _card_xml(
        4, 8.9, 1.35, 3.85, 5.35,
        title="3. 0-100 Risk & Tactics",
        bullets=[
            "Score = (avg_peak_score * 56) + (sources_hit * 8) + (4 impact bonus if >=4 stages w/ Cloud or DB).",
            "Severity: >=85 CRITICAL, >=65 HIGH, >=40 MEDIUM, <40 LOW.",
            "Lateral Movement is tagged when psexec/ssh/Invoke-Command appears or >=2 hosts are linked.",
            "Generates visual Attack Path + tailored mitigations.",
        ],
        accent=CRITICAL, body_size=11.5,
    )
    slides.append(_wrap_slide(s7))

    # Slide 8: Attack Walkthrough
    nid = [20]
    s8 = _header_shapes("7. Walkthrough: '2 AM Insider Takeover' (5 Formats)", "Observed scores and reasoning across all 5 guards while filtering benign noise", 8, nid)
    s8 += _table_xml(
        2, 0.6, 1.35, 12.1, 3.65,
        headers=["Time (UTC)", "Source & Format", "Actor / Entities", "Score & Decision", "Observed Reasoning & AI Basis"],
        rows=[
            ["02:05 / 02:16", "auth (plain) + web (nginx)", "priya.patel | Mumbai, IN", "0.368 / 0.158 (NON_ALERT)", "Within domestic baseline & normal 200_ok /dashboard/reports -> Ignored"],
            ["02:10:04", "web_logs (space_sep)", "anonymous | 185.220.101.45", "0.966 (ALERT)", "http_scan 404 on /admin,/wp-login,/api/config (45 req/10s)"],
            ["02:14:01-28", "auth_logs (plain_text)", "rohan.sharma | 185.220.101.45", "1.000 / 0.674 (ALERT)", "foreign_location=Moscow, RU (z=+4.0s), off_hours, 4 failures -> success"],
            ["02:18:15", "endpoint_logs (xml)", "rohan.sharma | WKSTN-042", "0.967 (ALERT)", "TF-IDF tokens: powershell.exe, -enc, administrators (Privilege Escalation)"],
            ["02:19:40", "endpoint_logs (xml)", "rohan.sharma | WKSTN-042", "ALERT", "Lateral Movement detected: psexec.exe \\\\PROD-DB-01"],
            ["02:21:09", "cloud_logs (nested json)", "rohan.sharma | 185.220.101.45", "1.000 (ALERT)", "bucket_made_public=1 (z=+4.0s), policy_or_iam_change=1 (z=+4.0s)"],
            ["02:25:33", "database_logs (csv)", "rohan.sharma | PROD-DB-01", "1.000 (ALERT)", "SELECT * customers_pii: 50,000 rows (z=+103.9s), 450 MB"],
        ],
        col_widths=[1.2, 2.2, 2.25, 2.1, 4.35],
    )
    s8 += _card_xml(
        3, 0.6, 5.2, 12.1, 1.55,
        title="Correlated Output: Incident INC-161566 -> 99 / 100 (CRITICAL)",
        bullets=[
            "Attack Path: 185.220.101.45 (IP) -> Web Recon -> rohan.sharma (User) -> WKSTN-042 (Escalation & Lateral Hop) -> Cloud Storage -> PROD-DB-01.",
            "Prioritized alongside Incident #2 (dev.intern / 45.133.1.99: 67/100 HIGH) + 4 Automated Mitigations (Disable user, Block IP, Revert S3 bucket, Isolate WKSTN-042).",
        ],
        accent=CRITICAL, fill_hex=PANEL_ALT, body_size=11,
    )
    slides.append(_wrap_slide(s8))

    # Slide 9: Structured Data & Orange Visualization
    nid = [20]
    s9 = _header_shapes("8. Structured CSV Data, Evaluation & Orange Visualization", "Training & predicting directly from structured CSVs for clear visual analysis", 9, nid)
    ev_kpis = [
        ("225 Test Logs", ["150 normal + 75 attacks across 5 CSVs"], ACCENT),
        ("100% Accuracy", ["TP=75, TN=150, FP=0, FN=0"], OK),
        ("3 Incidents", ["Correlated across test timeline"], CRITICAL),
        ("6 / 6 Tests", ["Full pytest suite passing in 4.72s"], VIOLET),
    ]
    for i, (h, b, c) in enumerate(ev_kpis):
        s9 += _card_xml(2 + i, 0.6 + i * 3.05, 1.35, 2.85, 1.35, title=h, bullets=b, accent=c, body_size=11)
    s9 += _card_xml(
        6, 0.6, 2.95, 5.9, 3.8,
        title="Structured Data & Result Files",
        bullets=[
            "structured_datasets/ (5 CSVs): auth_logs_structured.csv, web_logs_structured.csv, endpoint_logs_structured.csv, cloud_logs_structured.csv, database_logs_structured.csv.",
            "prediction_results/ (4 CSVs): predictions_all.csv, alerts_predicted.csv, non_alerts_predicted.csv, correlated_incidents.csv.",
            "Every result row includes actual_label, predicted_alert (ALERT / NON_ALERT), anomaly_score, model_used, reasoning, and top_ai_factors.",
        ],
        accent=ACCENT, body_size=11.5,
    )
    s9 += _card_xml(
        7, 6.8, 2.95, 5.9, 3.8,
        title="How to Visualize in Orange Data Mining",
        bullets=[
            "1. File Widget -> Open prediction_results/predictions_all.csv (Target: actual_label, Meta: reasoning & top_ai_factors).",
            "2. Data Table -> Inspect ALERT vs. NON_ALERT rows with plain-English reasoning.",
            "3. Scatter Plot (X=source, Y=anomaly_score, Color=predicted_alert) & Distributions.",
            "4. Load structured_datasets/*.csv into Test & Score -> Confusion Matrix / ROC Analysis.",
        ],
        accent=OK, body_size=11.5,
    )
    slides.append(_wrap_slide(s9))

    # Slide 10: Dashboard, History & Retraining
    nid = [20]
    s10 = _header_shapes("9. SOC Dashboard, Investigation History & Retraining Loop", "Closing the loop with persistent SQLite history, live alerts, and analyst feedback", 10, nid)
    s10 += _card_xml(
        2, 0.6, 1.35, 5.9, 2.55,
        title="Interactive Dashboard (static/index.html)",
        bullets=[
            "Prioritized Active Threats Queue ranked by Risk Score.",
            "Risk Gauge, Attack-Path Node Graph & Clickable Stage Timeline.",
            "Explainable AI Factors + Raw vs. Normalized JSON Inspector.",
            "Live Feed: ON/OFF (2.5s polling) + Raw Multi-Format Paste Drawer.",
        ],
        accent=ACCENT, body_size=11.5,
    )
    s10 += _card_xml(
        3, 6.8, 1.35, 5.9, 2.55,
        title="Investigation History & Mitigations (SQLite)",
        bullets=[
            "All correlated incidents persist in artifacts/feedback.db (investigations table).",
            "Survives window resets & server restarts via GET /history.",
            "One-click containment actions (Execute) log applied mitigations per incident.",
        ],
        accent=VIOLET, body_size=11.5,
    )
    s10 += _card_xml(
        4, 0.6, 4.15, 12.1, 2.6,
        title="Human-in-the-Loop Retraining & Production Scaling",
        bullets=[
            "Feedback Loop: Analysts click 'Confirm Threat' or 'Mark as False Positive' -> saved in SQLite -> POST /retrain updates model baselines to eliminate recurring false alarms.",
            "Live Streaming Demo: Run uvicorn src.api:app alongside scripts/simulate_realtime.py with Live Feed: ON.",
            "Production Path: Replace synthetic ingestion with Fluent Bit / Logstash -> Apache Kafka -> FastAPI inference workers + Redis sliding correlation windows.",
        ],
        accent=OK, fill_hex=PANEL_ALT, body_size=11.5,
    )
    slides.append(_wrap_slide(s10))
    return slides


def _patch_content_types(xml_bytes: bytes, n_slides: int) -> bytes:
    ns = "http://schemas.openxmlformats.org/package/2006/content-types"
    ET.register_namespace("", ns)
    root = ET.fromstring(xml_bytes)
    for i in range(1, n_slides + 1):
        el = ET.Element(f"{{{ns}}}Override")
        el.set("PartName", f"/ppt/slides/slide{i}.xml")
        el.set("ContentType", "application/vnd.openxmlformats-officedocument.presentationml.slide+xml")
        root.append(el)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _patch_pres_rels(xml_bytes: bytes, n_slides: int) -> bytes:
    ns = "http://schemas.openxmlformats.org/package/2006/relationships"
    ET.register_namespace("", ns)
    root = ET.fromstring(xml_bytes)
    rel_ids: list[str] = []
    for i in range(1, n_slides + 1):
        rid = f"rId{100 + i}"
        rel_ids.append(rid)
        el = ET.Element(f"{{{ns}}}Relationship")
        el.set("Id", rid)
        el.set("Type", "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide")
        el.set("Target", f"slides/slide{i}.xml")
        root.append(el)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _patch_presentation_xml(xml_bytes: bytes, n_slides: int) -> bytes:
    p_ns = "http://schemas.openxmlformats.org/presentationml/2006/main"
    a_ns = "http://schemas.openxmlformats.org/drawingml/2006/main"
    r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ET.register_namespace("p", p_ns)
    ET.register_namespace("a", a_ns)
    ET.register_namespace("r", r_ns)

    root = ET.fromstring(xml_bytes)
    # Set 16:9 widescreen dimensions
    sld_sz = root.find(f"{{{p_ns}}}sldSz")
    if sld_sz is not None:
        sld_sz.set("cx", str(SLIDE_W))
        sld_sz.set("cy", str(SLIDE_H))
        sld_sz.attrib.pop("type", None)

    # Insert <p:sldIdLst> immediately after <p:sldMasterIdLst>
    sld_id_lst = ET.Element(f"{{{p_ns}}}sldIdLst")
    for i in range(1, n_slides + 1):
        sld_id = ET.Element(f"{{{p_ns}}}sldId")
        sld_id.set("id", str(255 + i))
        sld_id.set(f"{{{r_ns}}}id", f"rId{100 + i}")
        sld_id_lst.append(sld_id)

    children = list(root)
    master_idx = next((idx for idx, ch in enumerate(children) if ch.tag == f"{{{p_ns}}}sldMasterIdLst"), 0)
    root.insert(master_idx + 1, sld_id_lst)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_deck(out_path: Path = OUT_PATH) -> Path:
    """Clone default.pptx template and populate 10 slides cleanly for Microsoft PowerPoint."""
    if not TEMPLATE_PPTX.exists():
        raise FileNotFoundError(f"Template not found: {TEMPLATE_PPTX}")

    slides = _build_slides()
    n_slides = len(slides)
    slide_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout7.xml"/>'
        '</Relationships>'
    ).encode("utf-8")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(TEMPLATE_PPTX, "r") as src, zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "[Content_Types].xml":
                data = _patch_content_types(data, n_slides)
            elif item.filename == "ppt/_rels/presentation.xml.rels":
                data = _patch_pres_rels(data, n_slides)
            elif item.filename == "ppt/presentation.xml":
                data = _patch_presentation_xml(data, n_slides)
            dst.writestr(item.filename, data)

        for i, slide_xml in enumerate(slides, start=1):
            slide_bytes = slide_xml.encode("utf-8")
            ET.fromstring(slide_bytes)
            dst.writestr(f"ppt/slides/slide{i}.xml", slide_bytes)
            dst.writestr(f"ppt/slides/_rels/slide{i}.xml.rels", slide_rels_xml)

    # Verify archive integrity and all rels targets
    with zipfile.ZipFile(out_path, "r") as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        for rn in [n for n in names if n.endswith(".rels")]:
            base = posixpath.dirname(posixpath.dirname(rn)) if "_rels/" in rn else ""
            for rel in ET.fromstring(zf.read(rn)):
                tgt = rel.attrib["Target"]
                full = posixpath.normpath(posixpath.join(base, tgt)) if base else tgt.lstrip("/")
                assert full in names, f"Missing {full} from {rn}"

    return out_path


if __name__ == "__main__":
    saved = build_deck()
    print(f"Created PowerPoint presentation: {saved} ({saved.stat().st_size} bytes)")
