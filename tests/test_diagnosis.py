from modules.ai_diagnosis import build_diagnosis_report
from modules.website_audit import AuditFinding, WebsiteAuditResult


def test_deterministic_diagnosis_rules():
    audit = WebsiteAuditResult(
        url="http://example.com",
        final_url="http://example.com",
        category="Business",
        available=True,
        status_code=200,
        response_time_ms=3100,
        page_title="Example",
        https_used=False,
        redirect_count=0,
        redirect_chain=["http://example.com"],
        broken_links=[],
        checked_links_count=1,
        total_links_found=1,
        missing_alt_count=0,
        total_images_count=0,
        has_viewport_meta=False,
        viewport_content="",
        forms_count=0,
        forms_without_labels_count=0,
        has_lang_attr=True,
        findings=[
            AuditFinding(
                id="slow-response-critical",
                category="Performance",
                title="Slow Page Response Time",
                severity="High",
                evidence="Measured 3100 ms",
            ),
            AuditFinding(
                id="no-https",
                category="HTTPS & Redirects",
                title="Unencrypted HTTP Connection",
                severity="High",
                evidence="HTTP used",
            ),
        ],
    )
    items = build_diagnosis_report(audit=audit)
    assert len(items) == 2
    assert items[0].actual_evidence == "Measured 3100 ms"
    assert "Possible reasons may include" in items[0].possible_reason
