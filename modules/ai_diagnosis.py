from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from modules.website_audit import AuditFinding, WebsiteAuditResult
from modules.workflow_testing import WorkflowTestResult


@dataclass
class DiagnosisItem:
    id: str
    problem_name: str
    actual_evidence: str
    possible_reason: str
    user_impact: str
    severity: str
    recommended_solution: str


_DETERMINISTIC_RULES = {
    "avail-unreachable": (
        "Possible reasons may include origin server downtime, DNS failure, firewall blocking, or network timeout. Backend server logs are required to confirm.",
        "Visitors cannot load the portal or complete public services.",
        "Verify DNS records, origin web server uptime, TLS certificates, and CDN/WAF access policies.",
    ),
    "http-error-status": (
        "Possible reasons may include misconfigured routing, upstream application exceptions (5xx), or access rules (4xx).",
        "Users encounter HTTP error responses instead of requested content.",
        "Inspect web server error logs for the failing URL and verify upstream health checks.",
    ),
    "slow-response-critical": (
        "Possible reasons may include unoptimized server processing, uncached database queries, large payloads, or network latency.",
        "High latency degrades mobile usability and increases user drop-off.",
        "Enable edge/HTTP caching, response compression (Brotli/Gzip), and profile server TTFB.",
    ),
    "slow-response-elevated": (
        "Possible reasons may include server delay, large HTML/asset payloads, or network latency.",
        "Noticeably slower page rendering for users on slower connections.",
        "Optimize server response caching and compress static/HTML responses.",
    ),
    "no-https": (
        "Possible reasons may include missing TLS certificates or missing HTTP-to-HTTPS redirect rules.",
        "Traffic lacks transport encryption and modern browsers display security warnings.",
        "Configure a valid TLS certificate and enforce permanent HTTPS redirects with HSTS.",
    ),
    "excessive-redirects": (
        "Possible reasons may include chained www/locale/HTTPS redirect rules.",
        "Extra round-trip hops delay initial page rendering.",
        "Consolidate redirect rules so clients resolve directly to the canonical HTTPS URL.",
    ),
    "broken-links": (
        "Possible reasons may include deleted pages, incorrect href URLs, or changed application routes.",
        "Users clicking navigation links encounter 404 or error responses.",
        "Fix broken href targets or add 301 redirects for relocated pages.",
    ),
    "missing-alt": (
        "Possible reasons may include CMS uploads missing alt attributes or decorative images lacking alt=\"\".",
        "Screen-reader users miss visual context, reducing accessibility compliance.",
        "Add descriptive alt text to informative images and empty alt=\"\" to decorative graphics.",
    ),
    "missing-viewport": (
        "Possible reasons may include legacy desktop templates omitting responsive viewport metadata.",
        "Mobile visitors experience zoomed-out, hard-to-use layouts.",
        'Insert <meta name="viewport" content="width=device-width, initial-scale=1.0"> in <head>.',
    ),
    "missing-lang": (
        "HTML layout template omits a language declaration.",
        "Assistive technologies may mispronounce or misclassify page content.",
        'Add an appropriate lang attribute such as <html lang="en">.',
    ),
    "form-accessibility": (
        "Form inputs rely on placeholders instead of explicit <label> or aria-label attributes.",
        "Keyboard and screen-reader users cannot reliably identify form fields.",
        "Bind every form control to a visible <label for='...'> or aria-label.",
    ),
}


def diagnose_finding(finding: AuditFinding) -> DiagnosisItem:
    reason, impact, solution = _DETERMINISTIC_RULES.get(
        finding.id,
        (
            "Possible cause inferred from passive HTTP/HTML inspection; server logs needed for confirmation.",
            "May reduce reliability, usability, or security posture.",
            "Review observed evidence and remediate the affected page or header.",
        ),
    )
    return DiagnosisItem(
        id=finding.id,
        problem_name=finding.title,
        actual_evidence=finding.evidence,
        possible_reason=reason,
        user_impact=impact,
        severity=finding.severity,
        recommended_solution=solution,
    )


def build_diagnosis_report(
    audit: Optional[WebsiteAuditResult] = None,
    workflow: Optional[WorkflowTestResult] = None,
) -> List[DiagnosisItem]:
    items: List[DiagnosisItem] = []
    if audit is not None:
        for finding in audit.findings:
            items.append(diagnose_finding(finding))

    if workflow is not None and not workflow.overall_passed:
        failed = next((s for s in workflow.steps if not s.passed and not s.skipped), None)
        if failed:
            reason = (
                "Possible reasons may include form validation errors, missing form elements, or session notices shown on the page."
                if failed.error_type == "Observable Form Error"
                else "Possible reasons may include changed routes, missing DOM selectors, or upstream page errors."
            )
            items.append(
                DiagnosisItem(
                    id=f"workflow-step-{failed.step_index}",
                    problem_name=f"Workflow Failure at Step {failed.step_index}: {failed.name}",
                    actual_evidence=failed.evidence,
                    possible_reason=reason,
                    user_impact=f'Users executing "{workflow.workflow_name}" cannot proceed past step {failed.step_index}.',
                    severity="High",
                    recommended_solution="Verify route HTTP response and expected DOM markup on the failing step.",
                )
            )
    return items
