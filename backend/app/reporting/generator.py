"""Report & Export Generator: PDF (ReportLab), Markdown, JSON, and CSV timeline exports."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import settings
from app.security.safety import ensure_within_directory, utc_now_iso


def build_pdf_bytes(title: str, report_id: str, metadata_pairs: list[tuple[str, str]], markdown_body: str) -> bytes:
    """Render a clean executive/technical PDF report offline using ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=LETTER,
        rightMargin=44,
        leftMargin=44,
        topMargin=46,
        bottomMargin=44,
        title=title,
        author="SENTINEL-X",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SXTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=16,
        textColor=colors.HexColor("#0B192C"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "SXSub",
        parent=styles["Normal"],
        fontSize=8.5,
        textColor=colors.HexColor("#3B82F6"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SXH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        textColor=colors.HexColor("#0F2942"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "SXBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=3,
    )

    story = [
        Paragraph("SENTINEL-X | TECHNICAL CYBERSECURITY REPORT", subtitle_style),
        Paragraph(_xml_escape(title), title_style),
    ]

    meta_rows = [["Report ID", report_id], ["Generated (UTC)", utc_now_iso()]] + [[k, v] for k, v in metadata_pairs]
    meta_table = Table(meta_rows, colWidths=[140, 380])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EFF6FF")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#0F2942")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 12))

    for raw_line in markdown_body.splitlines():
        line = raw_line.strip()
        if not line:
            story.append(Spacer(1, 3))
            continue
        if line.startswith("# "):
            continue  # Already shown as document title
        if line.startswith("## "):
            story.append(Paragraph(_xml_escape(line[3:]), h2_style))
        elif line.startswith("- "):
            story.append(Paragraph(f"• {_xml_escape(_strip_md(line[2:]))}", body_style))
        else:
            story.append(Paragraph(_xml_escape(_strip_md(line)), body_style))

    doc.build(story)
    return buf.getvalue()


def timeline_to_csv_bytes(events: list[dict[str, Any]]) -> bytes:
    out = io.StringIO()
    fields = ["timestamp_utc", "timestamp_raw", "source_timezone", "time_kind", "evidence_id", "source_file", "source_line", "event_type", "host", "user", "ip", "message"]
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for ev in events:
        writer.writerow(ev)
    return out.getvalue().encode("utf-8")


def save_report_file(
    title: str,
    source_type: str,
    source_id: str,
    report_format: str,
    content_bytes: bytes,
) -> dict[str, Any]:
    """Persist an exported report safely under settings.reports_dir and compute SHA-256."""
    settings.ensure_directories()
    report_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    ext = report_format.lower().strip().lstrip(".")
    if ext not in {"md", "json", "pdf", "csv", "txt", "py"}:
        ext = "txt"
    filename = f"{report_id}_{source_id}.{ext}"
    path = ensure_within_directory(settings.reports_dir, settings.reports_dir / filename)
    path.write_bytes(content_bytes)
    digest = hashlib.sha256(content_bytes).hexdigest()
    return {
        "report_id": report_id,
        "title": title,
        "source_type": source_type,
        "source_id": source_id,
        "report_format": ext,
        "content_path": str(path),
        "sha256": digest,
        "size_bytes": len(content_bytes),
    }


def json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def _strip_md(text: str) -> str:
    return text.replace("**", "").replace("`", "").replace("*", "")


def _xml_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
