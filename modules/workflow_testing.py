from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from bs4 import BeautifulSoup

from modules.website_audit import safe_passive_fetch, validate_public_http_url


@dataclass
class WorkflowStep:
    name: str
    url: str
    expected_status: int = 200
    expected_selector: str = ""
    expected_text: str = ""
    require_form: bool = False
    is_authenticated_step: bool = False


@dataclass
class WorkflowStepResult:
    step_index: int
    name: str
    url: str
    is_authenticated_step: bool
    passed: bool
    skipped: bool
    status_code: Optional[int]
    response_time_ms: int
    evidence: str
    error_type: Optional[str] = None


@dataclass
class WorkflowTestResult:
    workflow_name: str
    target_base_url: str
    workflow_scope: str
    overall_passed: bool
    failed_step_index: Optional[int]
    failed_step_name: Optional[str]
    steps: List[WorkflowStepResult] = field(default_factory=list)
    tested_at: str = ""


def run_workflow_test(
    workflow_name: str, target_base_url: str, steps: List[WorkflowStep]
) -> WorkflowTestResult:
    if not steps:
        raise ValueError("Workflow must contain at least one step.")
    validate_public_http_url(target_base_url)

    has_auth = any(s.is_authenticated_step for s in steps)
    results: List[WorkflowStepResult] = []
    failed_idx: Optional[int] = None
    failed_name: Optional[str] = None

    for idx, step in enumerate(steps, start=1):
        if step.is_authenticated_step:
            results.append(
                WorkflowStepResult(
                    step_index=idx,
                    name=step.name,
                    url=step.url,
                    is_authenticated_step=True,
                    passed=True,
                    skipped=True,
                    status_code=None,
                    response_time_ms=0,
                    evidence="Skipped under policy guardrail: authenticated/OTP steps never submit real user data.",
                    error_type="Policy Guardrail",
                )
            )
            continue

        try:
            step_url = validate_public_http_url(step.url)
            final_url, status_code, html, _, elapsed_ms = safe_passive_fetch(
                step_url, method="GET", timeout=9.0
            )
        except Exception as exc:
            results.append(
                WorkflowStepResult(
                    step_index=idx,
                    name=step.name,
                    url=step.url,
                    is_authenticated_step=False,
                    passed=False,
                    skipped=False,
                    status_code=None,
                    response_time_ms=0,
                    evidence=str(exc),
                    error_type="Navigation Failure",
                )
            )
            failed_idx, failed_name = idx, step.name
            break

        if status_code != step.expected_status:
            results.append(
                WorkflowStepResult(
                    step_index=idx,
                    name=step.name,
                    url=step_url,
                    is_authenticated_step=False,
                    passed=False,
                    skipped=False,
                    status_code=status_code,
                    response_time_ms=elapsed_ms,
                    evidence=f"Expected HTTP {step.expected_status}, received HTTP {status_code} at {final_url}.",
                    error_type="Navigation Failure",
                )
            )
            failed_idx, failed_name = idx, step.name
            break

        soup = BeautifulSoup(html, "html.parser")
        if step.expected_selector.strip():
            matched = soup.select(step.expected_selector.strip())
            if not matched:
                results.append(
                    WorkflowStepResult(
                        step_index=idx,
                        name=step.name,
                        url=step_url,
                        is_authenticated_step=False,
                        passed=False,
                        skipped=False,
                        status_code=status_code,
                        response_time_ms=elapsed_ms,
                        evidence=f'Expected selector "{step.expected_selector}" not found.',
                        error_type="Selector Missing",
                    )
                )
                failed_idx, failed_name = idx, step.name
                break

        if step.expected_text.strip():
            body_text = soup.get_text(" ", strip=True).lower()
            if step.expected_text.strip().lower() not in body_text:
                results.append(
                    WorkflowStepResult(
                        step_index=idx,
                        name=step.name,
                        url=step_url,
                        is_authenticated_step=False,
                        passed=False,
                        skipped=False,
                        status_code=status_code,
                        response_time_ms=elapsed_ms,
                        evidence=f'Expected text "{step.expected_text}" not present in page body.',
                        error_type="Text Missing",
                    )
                )
                failed_idx, failed_name = idx, step.name
                break

        if step.require_form:
            forms = soup.find_all("form")
            if not forms:
                results.append(
                    WorkflowStepResult(
                        step_index=idx,
                        name=step.name,
                        url=step_url,
                        is_authenticated_step=False,
                        passed=False,
                        skipped=False,
                        status_code=status_code,
                        response_time_ms=elapsed_ms,
                        evidence="Required <form> element missing from page.",
                        error_type="Observable Form Error",
                    )
                )
                failed_idx, failed_name = idx, step.name
                break

        results.append(
            WorkflowStepResult(
                step_index=idx,
                name=step.name,
                url=step_url,
                is_authenticated_step=False,
                passed=True,
                skipped=False,
                status_code=status_code,
                response_time_ms=elapsed_ms,
                evidence=f"HTTP {status_code} verified in {elapsed_ms} ms.",
            )
        )

    return WorkflowTestResult(
        workflow_name=workflow_name or "Public Portal Journey",
        target_base_url=target_base_url,
        workflow_scope=(
            "Authenticated Steps Skipped (Policy Safe)" if has_auth else "Public Pages Only"
        ),
        overall_passed=failed_idx is None,
        failed_step_index=failed_idx,
        failed_step_name=failed_name,
        steps=results,
        tested_at=datetime.now(timezone.utc).isoformat(),
    )
