from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fpdf import FPDF


def generate_pdf_report(
    output_path: Path,
    audit_data: Optional[Dict] = None,
    diagnosis_items: Optional[List[Dict]] = None,
    url_trust: Optional[Dict] = None,
) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "PORTALPULSE AI - Technical Reliability & Security Report", ln=True)
    pdf.set_font("Helvetica", size=9)
    pdf.cell(0, 6, f"Generated UTC: {datetime.now(timezone.utc).isoformat()}", ln=True)
    pdf.ln(4)

    if audit_data:
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "1. Website Details & Overall Health Summary", ln=True)
        pdf.set_font("Helvetica", size=10)
        for key, label in [
            ("url", "Target URL"),
            ("final_url", "Resolved URL"),
            ("category", "Category"),
            ("page_title", "Page Title"),
            ("status_code", "HTTP Status"),
            ("response_time_ms", "Response Time (ms)"),
            ("health_status", "Health Status"),
            ("health_summary", "Summary"),
            ("scanned_at", "Scan Timestamp"),
        ]:
            val = str(audit_data.get(key, "N/A"))
            pdf.multi_cell(0, 6, f"{label}: {val}")
        pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Detected Problems, Evidence & Recommended Solutions", ln=True)
    pdf.set_font("Helvetica", size=10)
    if not diagnosis_items:
        pdf.multi_cell(0, 6, "No problems detected in passive audit scope.")
    else:
        for idx, item in enumerate(diagnosis_items, start=1):
            pdf.set_font("Helvetica", "B", 10)
            pdf.multi_cell(0, 6, f"{idx}. {item['problem_name']} [{item['severity']}]")
            pdf.set_font("Helvetica", size=9)
            pdf.multi_cell(0, 5, f"Actual Evidence: {item['actual_evidence']}")
            pdf.multi_cell(0, 5, f"Possible Reason: {item['possible_reason']}")
            pdf.multi_cell(0, 5, f"User Impact: {item['user_impact']}")
            pdf.multi_cell(0, 5, f"Recommended Solution: {item['recommended_solution']}")
            pdf.ln(2)

    if url_trust:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "3. URL Trust Assessment", ln=True)
        pdf.set_font("Helvetica", size=10)
        pdf.multi_cell(0, 6, f"URL: {url_trust.get('url')}")
        pdf.multi_cell(0, 6, f"Classification: {url_trust.get('classification')}")
        pdf.multi_cell(
            0, 6, f"Phishing Probability: {float(url_trust.get('probability', 0)) * 100:.1f}%"
        )

    pdf.output(str(output_path))
    return output_path
