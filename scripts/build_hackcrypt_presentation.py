"""Populate the last 5 slides (LEVEL 01..05) of the HackCrypt 2.0 template with AegisTrace content."""

from __future__ import annotations

import zipfile
from html import escape
from pathlib import Path
from xml.etree import ElementTree as ET

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_PPTX = Path(
    r"C:\Users\Jay Kacha\.gemini\antigravity\brain\5e202ab5-8c6e-482e-9bab-10e31f00bb01\.user_uploaded\media_1798555227683_2798d27a.pptx"
)
OUT_PATH = BASE_DIR / "AegisTrace_HackCrypt.pptx"

EMU_PER_INCH = 914400

# HackCrypt 2.0 dark neon palette
PANEL = "14141B"
PANEL_ALT = "1B1926"
ROW_ALT = "101017"
BORDER = "2E2A3B"
TEXT = "F1F5F9"
MUTED = "94A3B8"
PINK = "FF1E6E"
TEAL = "2DD4BF"
BLUE = "38BDF8"
VIOLET = "A855F7"
CRITICAL = "EF4444"
HIGH = "F97316"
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
    margins_in: tuple[float, float, float, float] = (0.15, 0.11, 0.15, 0.10),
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


def _title_block(sp_id: int, title: str, subtitle: str) -> str:
    paras = (
        _para_xml(_run_xml(title, 22, TEXT, bold=True))
        + _para_xml(_run_xml(subtitle, 11.5, TEAL), space_before_pt=2)
    )
    return _shape_xml(sp_id, f"Title_{sp_id}", 0.70, 0.74, 8.45, 0.85, paras, margins_in=(0.0, 0.0, 0.0, 0.0))


def _card_xml(
    sp_id: int,
    left: float,
    top: float,
    width: float,
    height: float,
    title: str = "",
    bullets: list[str] | None = None,
    accent: str = PINK,
    fill_hex: str = PANEL,
    title_size: float = 12.5,
    body_size: float = 10.5,
) -> str:
    paras: list[str] = []
    if title:
        paras.append(_para_xml(_run_xml(title, title_size, accent, bold=True)))
    for item in bullets or []:
        prefix = "" if item.startswith(("->", "1.", "2.", "3.", "4.", "5.")) else "•  "
        paras.append(_para_xml(_run_xml(f"{prefix}{item}", body_size, TEXT), space_before_pt=4))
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
        adj=3500,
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
    font_size: float = 9.5,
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
            f'<a:txBody><a:bodyPr wrap="square" anchor="ctr" lIns="73152" rIns="73152" tIns="45720" bIns="45720"/>'
            f'<a:lstStyle/>{_para_xml(_run_xml(text, sz, fg_hex, bold=bold))}</a:txBody>'
            f'<a:tcPr anchor="ctr">{borders}<a:solidFill><a:srgbClr val="{bg_hex}"/></a:solidFill></a:tcPr>'
            f'</a:tc>'
        )

    tr_list = [
        f'<a:tr h="{row_h}">' + "".join(cell_xml(h, PANEL_ALT, TEAL, True, font_size + 0.5) for h in headers) + "</a:tr>"
    ]
    for idx, row in enumerate(rows, start=1):
        bg = PANEL if idx % 2 == 1 else ROW_ALT
        tr_list.append(
            f'<a:tr h="{row_h}">' + "".join(cell_xml(val, bg, TEXT, False, font_size) for val in row) + "</a:tr>"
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


def _slide_overlays() -> dict[int, str]:
    """Return XML fragments to append into slides 2..6 (LEVEL 01..LEVEL 05)."""
    overlays: dict[int, str] = {}

    # ------------------------------------------------------------------
    # SLIDE 2 (LEVEL 01): Problem, Why 5 Models & End-to-End Architecture
    # ------------------------------------------------------------------
    s2 = _title_block(
        20,
        "The Problem & End-to-End AI Architecture",
        "Connecting 5 disconnected 'security guards' through specialized ML models and deterministic pipeline agents",
    )
    s2 += _card_xml(
        21, 0.70, 1.65, 5.85, 2.85,
        title="Why Single-Source Alerts Fail ('5 Security Guards')",
        bullets=[
            "Identity, Web, Endpoint, Cloud, and Database systems log separately in 5 different formats (Plain Text, Nginx, XML, JSON, CSV).",
            "Traditional tools fire noisy isolated alerts and miss coordinated multi-step chains (e.g., anonymous scan -> login takeover -> PowerShell -> PsExec -> DB dump).",
        ],
        accent=PINK, body_size=10.5,
    )
    s2 += _card_xml(
        22, 6.78, 1.65, 5.85, 2.85,
        title="Models vs. Deterministic Agents (Design Rationale)",
        bullets=[
            "5 Specialized ML Models (not 1 giant model): DB/Auth numeric counts differ completely from Web/Endpoint command text.",
            "No LLM per raw log: Fast millisecond ML scoring + deterministic agents (parsers, normalizer, Union-Find correlator, SQLite history) scale cleanly.",
        ],
        accent=TEAL, body_size=10.5,
    )
    pipe_stages = [
        ("1. Parsers", ["Plain Text, Nginx,", "XML, JSON, CSV"], BLUE),
        ("2. Normalizer", ["Unified user, ip,", "host, UTC schema"], VIOLET),
        ("3. 5 AI Models", ["3 Isolation Forests", "2 TF-IDF + LogReg"], TEAL),
        ("4. Correlator", ["30-min Union-Find", ">=2 sources gate"], HIGH),
        ("5. SOC & Loop", ["0-100 Risk, Path,", "SQLite + Retrain"], PINK),
    ]
    for i, (pt, pb, col) in enumerate(pipe_stages):
        x = 0.70 + i * 2.42
        s2 += _card_xml(23 + i, x, 4.72, 2.22, 1.92, title=pt, bullets=pb, accent=col, fill_hex=PANEL_ALT, title_size=11.5, body_size=10.0)
        if i < 4:
            s2 += _shape_xml(
                30 + i, f"Arr_{i}", x + 2.22, 5.42, 0.20, 0.45,
                _para_xml(_run_xml("->", 12, PINK, bold=True), align="ctr"),
                margins_in=(0, 0, 0, 0),
            )
    overlays[2] = s2

    # ------------------------------------------------------------------
    # SLIDE 3 (LEVEL 02): Multi-Format Ingestion & Normalization
    # ------------------------------------------------------------------
    s3 = _title_block(
        20,
        "Multi-Format Ingestion & Normalization Layer",
        "Transforming 5 real-world log styles into one canonical NormalizedLog contract",
    )
    s3 += _table_xml(
        21, 0.70, 1.68, 11.93, 3.25,
        headers=["Guard / Source", "Real-World Format", "Raw Input Style (src/parsers.py)", "Normalized Output (src/schema.py)"],
        rows=[
            ["auth_logs", "Plain Text KV", "2026-12-28T02:14:01Z auth user=rohan.sharma src_ip=185.220.101.45 ...", "user='rohan.sharma', ip='185.220.101.45', event='login_failed'"],
            ["web_logs", "Space-Sep Nginx", "185.220.101.45 - anonymous [28/Dec/2026:02:10:04 +0000] \"GET /admin\" 404 512", "ip='185.220.101.45', status='404_not_found', event='http_scan'"],
            ["endpoint_logs", "Sysmon / Win XML", "<Event><Computer>WKSTN-042</Computer><Data Name='CommandLine'>psexec...</Data></Event>", "host='WKSTN-042', user='rohan.sharma', details='Executed: psexec...'"],
            ["cloud_logs", "Nested CloudTrail", "{\"eventSource\":\"s3.amazonaws.com\",\"userIdentity\":{\"userName\":\"rohan.sharma\"}}", "Flattens nested keys -> user='rohan.sharma', ip='185.220.101.45'"],
            ["database_logs", "CSV Audit Export", "timestamp,source,user,db_host,event,status,query -> ...,PROD-DB-01,bulk_export,...", "host='PROD-DB-01', user='rohan.sharma', event='bulk_export'"],
        ],
        col_widths=[1.45, 1.90, 4.93, 3.65],
        font_size=9.5,
    )
    s3 += _card_xml(
        22, 0.70, 5.12, 11.93, 1.55,
        title="Why Normalization Must Happen Before AI & Correlation",
        bullets=[
            "Field Aliasing (_FIELD_ALIASES): Unifies src_ip / clientIP / remote_addr / sourceIPAddress -> ip, and TargetUserName / userIdentity.userName -> user with UTC timestamps.",
            "Enables Cross-System Joining: Without unified ip, user, and host keys, an 'anonymous' web scan could never link to rohan.sharma's login and endpoint hops.",
        ],
        accent=PINK, fill_hex=PANEL_ALT, body_size=10.5,
    )
    overlays[3] = s3

    # ------------------------------------------------------------------
    # SLIDE 4 (LEVEL 03): Unsupervised Models (Auth, Cloud, Database)
    # ------------------------------------------------------------------
    s4 = _title_block(
        20,
        "Unsupervised Behavioral Models (Auth, Cloud, Database)",
        "CalibratedIsolationModel: Standardized Isolation Forest + Baseline Z-Deviation",
    )
    s4 += _table_xml(
        21, 0.70, 1.65, 11.93, 2.75,
        headers=["Source", "Training Data Used", "Why This Data & Model?", "Numeric Features Extracted (src/features.py)"],
        rows=[
            ["auth_logs", "350 clean normal logins\n(incl. 10% early/late domestic VPN)", "Learns normal hours & domestic IPs; catches brute-force & foreign takeovers without labeled attacks.", "login_hour_utc, off_hours_flag, foreign_location_flag, failed_login_flag, failed_attempt_count, success_after_failures, suspicious_auth_context"],
            ["cloud_logs", "300 normal AWS/Azure API calls\n(s3_get_object, ec2_describe)", "Cloud sabotage (PUBLIC S3 flips, disabled logging) is rare; flags any sudden policy deviation.", "off_hours_flag, foreign_location_flag, policy_or_iam_change, bucket_made_public, logging_tamper_flag, status_severity_level"],
            ["database_logs", "300 normal query rows\n(incl. 2,400-row finance reports)", "Learns normal query sizes & scheduled jobs so finance exports don't false-alarm while 50k-row PII dumps spike >100s.", "off_hours_flag, rows_returned, export_volume_mb, select_star_flag, sensitive_table_flag, bulk_export_flag, status_severity_level"],
        ],
        col_widths=[1.35, 2.75, 3.60, 4.23],
        font_size=9.5,
    )
    s4 += _card_xml(
        22, 0.70, 4.58, 5.85, 2.10,
        title="How CalibratedIsolationModel Scores (0.0 - 1.0)",
        bullets=[
            "1. Standardize: z = (x - mean) / max(std, 0.25) so rare 0->1 flags register clearly.",
            "2. Isolation Forest (150 trees, subsample 256): shorter path = easier to isolate = higher anomaly.",
            "3. Combine tree score (p_iforest) + RMS Z-deviation (p_zdev): 1 - (1 - p_iforest)(1 - p_zdev).",
        ],
        accent=TEAL, body_size=10.2,
    )
    s4 += _card_xml(
        23, 6.78, 4.58, 5.85, 2.10,
        title="Why Combine Isolation Forest + Z-Deviation?",
        bullets=[
            "Pure Isolation Forests only split on features that vary inside normal baseline rows.",
            "Pairing tree depth with Z-deviation guarantees previously constant-zero policy flags (e.g., bucket_made_public=1) immediately push the score near 1.00.",
        ],
        accent=PINK, body_size=10.5,
    )
    overlays[4] = s4

    # ------------------------------------------------------------------
    # SLIDE 5 (LEVEL 04): Supervised NLP Models (Web & Endpoint)
    # ------------------------------------------------------------------
    s5 = _title_block(
        20,
        "Supervised NLP Classifiers (Web & Endpoint)",
        "NumpyTfidfLogisticClassifier: Word + Character N-Gram TF-IDF & Balanced Logistic Regression",
    )
    s5 += _table_xml(
        21, 0.70, 1.68, 11.93, 2.25,
        headers=["Source", "Training Data Used", "Tokenization & Classifier Design", "Attack Patterns Learned"],
        rows=[
            ["web_logs", "430 labeled rows\n(250 normal 200_ok + 180 attacks)", "Word (1,2)-grams + Char (3,4)-grams TF-IDF + L2-regularized balanced Logistic Regression", "Directory scans (/admin, /.env, high_request_burst), SQLi (' OR 1=1-- UNION SELECT), XSS (<script>), path traversal (../)"],
            ["endpoint_logs", "430 labeled rows\n(250 normal dev/office + 180 attacks)", "Word (1,2)-grams TF-IDF + L2-regularized balanced Logistic Regression", "Encoded PowerShell (-enc), net localgroup Administrators, Lateral Movement (psexec, Invoke-Command, wmic /node, ssh), vssadmin, lsass"],
        ],
        col_widths=[1.40, 2.45, 3.65, 4.43],
        font_size=9.5,
    )
    s5 += _card_xml(
        22, 0.70, 4.18, 5.85, 2.50,
        title="Why Supervised NLP Works Best Here",
        bullets=[
            "Web URLs and endpoint commands are unstructured text strings, not fixed numeric columns.",
            "Character 3-4 n-grams catch obfuscated SQLi/XSS syntax ('--', '<script>', '../') even in unseen URLs.",
            "Class-balanced weighting prevents normal traffic from drowning out rare attack commands.",
        ],
        accent=VIOLET, body_size=10.5,
    )
    s5 += _card_xml(
        23, 6.78, 4.18, 5.85, 2.50,
        title="Training on Structured CSVs & Open-Source Datasets",
        bullets=[
            "Tested on 225 structured CSV test logs (150 normal + 75 attacks): 100% accuracy (TP=75, TN=150, FP=0, FN=0) & Orange Data Mining ready.",
            "Production upgrade: drop CSIC 2010 / CICIDS (Web), OTRF Mordor Sysmon (Endpoint), LANL / CERT (Auth), and CloudTrail logs into train_from_dataset().",
        ],
        accent=TEAL, body_size=10.5,
    )
    overlays[5] = s5

    # ------------------------------------------------------------------
    # SLIDE 6 (LEVEL 05): Basis of Results & Walkthrough
    # ------------------------------------------------------------------
    s6 = _title_block(
        20,
        "Basis of Results & '2 AM Insider Takeover' Walkthrough",
        "Exact scoring rules, correlation logic, and observed 5-format detection output",
    )
    basis_cards = [
        ("1. Per-Log Alert Basis", ["score >= 0.60 -> ALERT; < 0.60 -> NON_ALERT.", "Outputs reasoning + top_ai_factors (z-deviations / TF-IDF weights)."], TEAL),
        ("2. Cross-Source Graph", ["30-min sliding window Union-Find over user, ip, host (ignores 'anonymous').", "Alert-fatigue gate: >=2 sources required."], BLUE),
        ("3. 0-100 Risk & Tactics", ["(avg_peak * 56) + (sources * 8) + 4 impact bonus (>=85 CRITICAL).", "Tags Lateral Movement & builds Attack Path."], PINK),
    ]
    for i, (bt, bb, col) in enumerate(basis_cards):
        s6 += _card_xml(21 + i, 0.70 + i * 4.04, 1.62, 3.85, 1.62, title=bt, bullets=bb, accent=col, title_size=11.5, body_size=9.8)

    s6 += _table_xml(
        24, 0.70, 3.38, 11.93, 2.58,
        headers=["Time", "Source (Format)", "Actor / Entity", "Score & Result", "Observed Basis & Reasoning"],
        rows=[
            ["02:05 / 02:16", "auth (plain) + web (nginx)", "priya.patel | Mumbai, IN", "0.368 / 0.158 (NON_ALERT)", "Normal domestic VPN & 200_ok /dashboard/reports -> Ignored"],
            ["02:10:04", "web_logs (space_sep)", "anonymous | 185.220.101.45", "0.966 (ALERT)", "http_scan 404 on /admin,/wp-login,/api/config (45 req/10s)"],
            ["02:14:01-28", "auth_logs (plain_text)", "rohan.sharma | 185.220.101.45", "1.000 / 0.674 (ALERT)", "Moscow, RU (z=+4.0s), off-hours, 4 failures -> success"],
            ["02:18 - 02:19", "endpoint_logs (xml)", "rohan.sharma | WKSTN-042", "0.967+ (ALERT)", "PowerShell Admin escalation + PsExec Lateral Movement -> PROD-DB-01"],
            ["02:21 - 02:25", "cloud (json) + db (csv)", "rohan.sharma | PROD-DB-01", "1.000 / 1.000 (ALERT)", "S3 PRIVATE->PUBLIC + SELECT * customers_pii 50k rows (450 MB)"],
        ],
        col_widths=[1.15, 2.15, 2.25, 2.10, 4.28],
        font_size=9.0,
    )
    s6 += _card_xml(
        25, 0.70, 6.06, 11.93, 0.72,
        bullets=["Correlated Output: INC-161566 -> 99/100 CRITICAL (plus #2 dev.intern: 67/100 HIGH) | 4 Automated Mitigations + SQLite History & POST /retrain."],
        fill_hex=PANEL_ALT, body_size=10.0,
    )
    overlays[6] = s6

    return overlays


def _inject_shapes_into_slide(slide_bytes: bytes, extra_shapes_xml: str) -> bytes:
    """Append extra shapes/tables into an existing template slide's <p:spTree> preserving namespaces."""
    text = slide_bytes.decode("utf-8")
    marker = "</p:spTree>"
    idx = text.rfind(marker)
    if idx == -1:
        raise ValueError("Template slide missing </p:spTree>")
    patched = text[:idx] + extra_shapes_xml + text[idx:]
    ET.fromstring(patched.encode("utf-8"))
    return patched.encode("utf-8")


def build_deck(out_path: Path = OUT_PATH) -> Path:
    if not TEMPLATE_PPTX.exists():
        raise FileNotFoundError(f"HackCrypt template not found: {TEMPLATE_PPTX}")

    overlays = _slide_overlays()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(TEMPLATE_PPTX, "r") as src, zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            for slide_num, extra_xml in overlays.items():
                if item.filename == f"ppt/slides/slide{slide_num}.xml":
                    data = _inject_shapes_into_slide(data, extra_xml)
                    break
            dst.writestr(item.filename, data)

    with zipfile.ZipFile(out_path, "r") as zf:
        assert zf.testzip() is None
        for name in zf.namelist():
            if name.endswith((".xml", ".rels")):
                ET.fromstring(zf.read(name))

    return out_path


if __name__ == "__main__":
    saved = build_deck()
    print(f"Created HackCrypt presentation: {saved} ({saved.stat().st_size} bytes)")
