
       
from __future__ import annotations

import re
import math
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fpdf import FPDF


def safe_pdf_text(value: object) -> str:
    """Convert data into safe Helvetica-compatible PDF text."""

    if value is None:
        return "N/A"

    text = str(value)

    text = unicodedata.normalize("NFKD", text)
    text = text.encode("latin-1", errors="replace").decode("latin-1")

    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)

    # Add break opportunities to long URLs and hashes.
    text = re.sub(r"(\S{25})", r"\1 ", text)

    return text.strip() or "N/A"


def generate_pdf_report(
    output_path: Path,
    audit_data: Optional[Dict] = None,
    diagnosis_items: Optional[List[Dict]] = None,
    url_trust: Optional[Dict] = None,
) -> Path:

    output_path.parent.mkdir(parents=True, exist_ok=True)

    pdf = FPDF(orientation="P", unit="mm", format="A4")

    pdf.set_margins(15, 15, 15)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def write_text(label: str, value: object, height: int = 6):

        text = safe_pdf_text(f"{label}: {value}")

        pdf.set_x(pdf.l_margin)

        pdf.multi_cell(
            w=pdf.epw,
            h=height,
            text=text,
            new_x="LMARGIN",
            new_y="NEXT",
        )

        pdf.ln(2)

    def heading(title: str):

        pdf.set_font("Helvetica", "B", 12)
        pdf.set_x(pdf.l_margin)

        pdf.multi_cell(
            w=pdf.epw,
            h=8,
            text=safe_pdf_text(title),
            new_x="LMARGIN",
            new_y="NEXT",
        )

        pdf.ln(2)

    # REPORT TITLE
    pdf.set_font("Helvetica", "B", 16)

    pdf.multi_cell(
        w=pdf.epw,
        h=10,
        text="PORTALPULSE AI - Technical Reliability & Security Report",
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.ln(3)

    pdf.set_font("Helvetica", size=9)

    write_text(
        "Generated UTC",
        datetime.now(timezone.utc).isoformat(),
    )

    # 1. WEBSITE DETAILS
    if audit_data:

        heading("1. Website Details & Overall Health Summary")

        pdf.set_font("Helvetica", size=10)

        fields = [
            ("url", "Target URL"),
            ("final_url", "Resolved URL"),
            ("category", "Category"),
            ("page_title", "Page Title"),
            ("status_code", "HTTP Status"),
            ("response_time_ms", "Response Time (ms)"),
            ("health_status", "Health Status"),
            ("health_summary", "Summary"),
            ("scanned_at", "Scan Timestamp"),
        ]

        for key, label in fields:
            write_text(label, audit_data.get(key, "N/A"))

    # 2. DIAGNOSIS
    pdf.ln(3)
    heading("2. Detected Problems, Evidence & Recommended Solutions")

    if not diagnosis_items:

        pdf.set_font("Helvetica", size=10)

        write_text(
            "Result",
            "No problems detected in passive audit scope.",
        )

    else:

        for idx, item in enumerate(diagnosis_items, start=1):

            pdf.set_font("Helvetica", "B", 10)

            title = safe_pdf_text(
                f"{idx}. {item.get('problem_name', 'Finding')} "
                f"[{item.get('severity', 'N/A')}]"
            )

            pdf.multi_cell(
                w=pdf.epw,
                h=6,
                text=title,
                new_x="LMARGIN",
                new_y="NEXT",
            )

            pdf.set_font("Helvetica", size=9)

            fields = [
                ("actual_evidence", "Actual Evidence"),
                ("possible_reason", "Possible Reason"),
                ("user_impact", "User Impact"),
                ("recommended_solution", "Recommended Solution"),
            ]

            for key, label in fields:
                write_text(label, item.get(key, "N/A"), 5)

            pdf.ln(2)

    # 3. URL TRUST
    if url_trust:

        pdf.ln(3)
        heading("3. URL Trust Assessment")

        pdf.set_font("Helvetica", size=10)

        write_text("URL", url_trust.get("url", "N/A"))

        write_text(
            "Classification",
            url_trust.get("classification", "N/A"),
        )

        try:
            probability = float(url_trust.get("probability", 0))

            if not math.isfinite(probability):
                raise ValueError("Invalid probability")

            probability_text = f"{probability * 100:.1f}%"

        except (ValueError, TypeError, OverflowError):
            probability_text = "N/A"

        write_text("Phishing Probability", probability_text)

    # SAVE PDF
    pdf.output(str(output_path))

    return output_path

