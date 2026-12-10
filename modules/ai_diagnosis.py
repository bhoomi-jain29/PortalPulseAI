from __future__ import annotations

from dataclasses import dataclass, field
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


@dataclass
class DiagnosisSummary:
    has_context: bool
    status: str  # "No Data" | "No significant issues detected" | "Issues Detected"
    target_label: str
    confirmed_checks: List[str] = field(default_factory=list)
    items: List[DiagnosisItem] = field(default_factory=list)


_DETERMINISTIC_RULES = {
    "avail-unreachable": (
        "Possible reasons may include origin server downtime, DNS lookup failure, firewall/WAF blocking, or network timeout. Server logs are required to confirm the internal cause.",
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

_WORKFLOW_REASON_BY_TYPE = {
    "DNS Failure": (
        "Possible reasons may include an unreachable DNS resolver, temporary lookup failure, or a mistyped/unregistered domain name.",
        "Verify domain spelling and test DNS resolution from the runtime environment.",
    ),
    "Connection Failure": (
        "Possible reasons may include target server timeout, TLS handshake failure, firewall blocking, or connection refusal. Server logs are needed to confirm.",
        "Verify origin server reachability, TLS certificates, and timeout limits.",
    ),
    "HTTP Error": (
        "Possible reasons may include deleted routes, missing pages (404), access restrictions (403), or server exceptions (5xx).",
        "Verify the URL path and inspect server routing or application logs for the failing HTTP status.",
    ),
    "Selector Missing": (
        "Possible reasons may include changed HTML structure, client-side JavaScript rendering not present in static HTML, or an unexpected landing page.",
        "Confirm the expected CSS selector exists in the server-rendered HTML response.",
    ),
    "Text Missing": (
        "Possible reasons may include updated page copy, localization differences, or a redirect to a different page.",
        "Compare the rendered page content against the expected text assertion.",
    ),
    "Observable Form Error": (
        "Possible reasons may include missing form markup, validation errors, or session notices shown on the page.",
        "Inspect the public form markup and any visible validation messages on the step URL.",
    ),
    "URL / SSRF Validation Error": (
        "The step URL failed safety validation (only public http:// and https:// addresses are allowed).",
        "Provide a valid public http:// or https:// URL.",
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
            reason, solution = _WORKFLOW_REASON_BY_TYPE.get(
                failed.error_type or "",
                (
                    "Possible reasons may include changed routes, missing DOM selectors, or upstream page errors.",
                    "Verify route HTTP response and expected DOM markup on the failing step.",
                ),
            )
            items.append(
                DiagnosisItem(
                    id=f"workflow-step-{failed.step_index}",
                    problem_name=f"Workflow Failure at Step {failed.step_index} ({failed.error_type or 'Failure'}): {failed.name}",
                    actual_evidence=failed.evidence,
                    possible_reason=reason,
                    user_impact=f'Users executing "{workflow.workflow_name}" cannot proceed past step {failed.step_index}.',
                    severity="Critical"
                    if failed.error_type in ("DNS Failure", "Connection Failure")
                    else "High",
                    recommended_solution=solution,
                )
            )
    return items


def build_diagnosis_summary(
    audit: Optional[WebsiteAuditResult] = None,
    workflow: Optional[WorkflowTestResult] = None,
) -> DiagnosisSummary:
    if audit is None and workflow is None:
        return DiagnosisSummary(
            has_context=False,
            status="No Data",
            target_label="",
        )

    confirmed_checks: List[str] = []
    target_parts: List[str] = []

    if audit is not None:
        target_parts.append(f"Audit: {audit.url} ({audit.scanned_at})")
        if audit.available:
            confirmed_checks.append(
                f"Availability & HTTP: Reachable at {audit.final_url} with HTTP {audit.status_code} in {audit.response_time_ms} ms."
            )
        else:
            confirmed_checks.append(
                f"Availability & HTTP: Target {audit.url} was unreachable during passive scan."
            )
        confirmed_checks.append(
            f"Transport & Redirects: {'HTTPS enabled' if audit.https_used else 'Unencrypted HTTP'} · {audit.redirect_count} redirect hop(s)."
        )
        confirmed_checks.append(
            f"Metadata & Accessibility: Page title \"{audit.page_title}\" · Viewport meta {'present' if audit.has_viewport_meta else 'missing'} · HTML lang {'present' if audit.has_lang_attr else 'missing'} · {audit.missing_alt_count}/{audit.total_images_count} images missing alt."
        )
        confirmed_checks.append(
            f"Links & Forms: Checked {audit.checked_links_count} of {audit.total_links_found} links ({len(audit.broken_links)} broken) · {audit.forms_count} form(s) ({audit.forms_without_labels_count} with unlabeled inputs)."
        )

    if workflow is not None:
        target_parts.append(f"Workflow: {workflow.workflow_name} ({workflow.tested_at})")
        passed_steps = sum(1 for s in workflow.steps if s.passed and not s.skipped)
        skipped_steps = sum(1 for s in workflow.steps if s.skipped)
        if workflow.overall_passed:
            confirmed_checks.append(
                f"Workflow Verification: {passed_steps} public step(s) passed ({skipped_steps} authenticated step(s) policy-skipped) for {workflow.target_base_url}."
            )
        else:
            confirmed_checks.append(
                f"Workflow Verification: Failed at Step {workflow.failed_step_index} ({workflow.failed_step_name}) out of {len(workflow.steps)} executed step(s)."
            )

    items = build_diagnosis_report(audit=audit, workflow=workflow)
    status = "Issues Detected" if items else "No significant issues detected"

    return DiagnosisSummary(
        has_context=True,
        status=status,
        target_label=" | ".join(target_parts),
        confirmed_checks=confirmed_checks,
        items=items,
    )
