from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

BLOCKED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}


def is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_http_url(raw_url: str) -> str:
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are allowed.")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("URL hostname is missing.")
    if (
        hostname in BLOCKED_HOSTS
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise ValueError(f"Blocked local or internal hostname: {hostname}")

    try:
        ipaddress.ip_address(hostname)
        if is_private_or_reserved_ip(hostname):
            raise ValueError(f"Blocked private or reserved IP address: {hostname}")
        return url
    except ValueError as exc:
        if "Blocked private" in str(exc):
            raise

    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {hostname}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records found for {hostname}")

    for info in infos:
        resolved_ip = info[4][0]
        if is_private_or_reserved_ip(resolved_ip):
            raise ValueError(
                f"DNS for {hostname} resolved to restricted address {resolved_ip}; blocked."
            )
    return url


def safe_passive_fetch(
    raw_url: str,
    method: str = "GET",
    timeout: float = 10.0,
    max_bytes: int = 1_500_000,
    max_redirects: int = 5,
) -> Tuple[str, int, str, List[str], int]:
    current_url = validate_public_http_url(raw_url)
    redirect_chain = [current_url]
    headers = {"User-Agent": "PortalPulseAI-PassiveAuditor/1.0"}
    started = time.perf_counter()

    for hop in range(max_redirects + 1):
        resp = requests.request(
            method=method,
            url=current_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location")
            resp.close()
            if not loc:
                raise ValueError(f"Redirect ({resp.status_code}) missing Location header.")
            if hop == max_redirects:
                raise ValueError(f"Exceeded maximum redirects ({max_redirects}).")
            next_url = urljoin(current_url, loc)
            current_url = validate_public_http_url(next_url)
            redirect_chain.append(current_url)
            continue

        chunks = []
        total = 0
        if method == "GET":
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                if total + len(chunk) > max_bytes:
                    chunks.append(chunk[: max_bytes - total])
                    break
                chunks.append(chunk)
                total += len(chunk)
        resp.close()
        body = b"".join(chunks).decode("utf-8", errors="replace")
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return current_url, resp.status_code, body, redirect_chain, elapsed_ms

    raise ValueError("Redirect loop exceeded limit.")


@dataclass
class AuditFinding:
    id: str
    category: str
    title: str
    severity: str
    evidence: str


@dataclass
class WebsiteAuditResult:
    url: str
    final_url: str
    category: str
    available: bool
    status_code: Optional[int]
    response_time_ms: int
    page_title: str
    https_used: bool
    redirect_count: int
    redirect_chain: List[str]
    broken_links: List[dict]
    checked_links_count: int
    total_links_found: int
    missing_alt_count: int
    total_images_count: int
    has_viewport_meta: bool
    viewport_content: str
    forms_count: int
    forms_without_labels_count: int
    has_lang_attr: bool
    findings: List[AuditFinding] = field(default_factory=list)
    health_summary: str = ""
    health_status: str = "Healthy"
    scanned_at: str = ""
    is_demo: bool = False


def run_website_audit(raw_url: str, category: str = "Other Public Website") -> WebsiteAuditResult:
    scanned_at = datetime.now(timezone.utc).isoformat()
    validated_url = validate_public_http_url(raw_url)

    try:
        final_url, status_code, html, redirect_chain, elapsed_ms = safe_passive_fetch(
            validated_url, method="GET"
        )
    except Exception as exc:
        finding = AuditFinding(
            id="avail-unreachable",
            category="Availability",
            title="Website Unreachable or Timed Out",
            severity="Critical",
            evidence=str(exc),
        )
        return WebsiteAuditResult(
            url=validated_url,
            final_url=validated_url,
            category=category,
            available=False,
            status_code=None,
            response_time_ms=0,
            page_title="Unavailable",
            https_used=validated_url.startswith("https://"),
            redirect_count=0,
            redirect_chain=[validated_url],
            broken_links=[],
            checked_links_count=0,
            total_links_found=0,
            missing_alt_count=0,
            total_images_count=0,
            has_viewport_meta=False,
            viewport_content="",
            forms_count=0,
            forms_without_labels_count=0,
            has_lang_attr=False,
            findings=[finding],
            health_summary=f"Target {validated_url} unreachable: {exc}",
            health_status="Critical",
            scanned_at=scanned_at,
        )

    final_parsed = urlparse(final_url)
    https_used = final_parsed.scheme == "https"
    redirect_count = max(0, len(redirect_chain) - 1)
    available = 200 <= status_code < 400

    soup = BeautifulSoup(html, "html.parser")
    title_tag = soup.find("title")
    page_title = title_tag.get_text(strip=True) if title_tag else "(Missing <title> tag)"

    html_tag = soup.find("html")
    has_lang_attr = bool(html_tag and html_tag.get("lang"))

    viewport_tag = soup.find("meta", attrs={"name": "viewport"})
    viewport_content = (viewport_tag.get("content") or "").strip() if viewport_tag else ""
    has_viewport_meta = bool(viewport_content)

    images = soup.find_all("img")
    missing_alt_count = sum(1 for img in images if img.get("alt") is None)

    forms = soup.find_all("form")
    forms_without_labels = 0
    for form in forms:
        inputs = form.find_all(["input", "select", "textarea"])
        missing_lbl = False
        for inp in inputs:
            if inp.name == "input" and inp.get("type", "").lower() in ("hidden", "submit", "button"):
                continue
            inp_id = inp.get("id")
            has_aria = bool(inp.get("aria-label") or inp.get("aria-labelledby"))
            has_parent_lbl = inp.find_parent("label") is not None
            has_for_lbl = bool(inp_id and form.find("label", attrs={"for": inp_id}))
            if not (has_aria or has_parent_lbl or has_for_lbl):
                missing_lbl = True
        if missing_lbl:
            forms_without_labels += 1

    # Bounded same-domain link check
    origin_host = (final_parsed.hostname or "").lower()
    same_domain_links = {}
    total_links_found = 0
    for a_tag in soup.find_all("a", href=True):
        href = a_tag["href"].strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        total_links_found += 1
        resolved = urljoin(final_url, href).split("#")[0]
        parsed_link = urlparse(resolved)
        if (
            parsed_link.scheme in ("http", "https")
            and (parsed_link.hostname or "").lower() == origin_host
            and resolved != final_url
            and resolved not in same_domain_links
        ):
            same_domain_links[resolved] = a_tag.get_text(strip=True)[:60]

    broken_links = []
    links_to_check = list(same_domain_links.items())[:10]
    for link_url, anchor_text in links_to_check:
        try:
            _, link_status, _, _, _ = safe_passive_fetch(
                link_url, method="HEAD", timeout=4.5, max_bytes=65536, max_redirects=3
            )
            if link_status in (403, 405):
                _, link_status, _, _, _ = safe_passive_fetch(
                    link_url, method="GET", timeout=4.5, max_bytes=131072, max_redirects=3
                )
            if link_status >= 400:
                broken_links.append(
                    {
                        "url": link_url,
                        "statusCode": link_status,
                        "reason": f"HTTP {link_status} error response",
                        "anchorText": anchor_text or "(no link text)",
                    }
                )
        except Exception as exc:
            broken_links.append(
                {
                    "url": link_url,
                    "statusCode": None,
                    "reason": str(exc),
                    "anchorText": anchor_text or "(no link text)",
                }
            )

    findings: List[AuditFinding] = []
    if not available:
        findings.append(
            AuditFinding(
                id="http-error-status",
                category="Availability",
                title=f"Non-Success HTTP Status ({status_code})",
                severity="Critical" if status_code >= 500 else "High",
                evidence=f"GET {final_url} returned HTTP {status_code}.",
            )
        )
    if elapsed_ms > 2500:
        findings.append(
            AuditFinding(
                id="slow-response-critical",
                category="Performance",
                title="Slow Page Response Time",
                severity="High",
                evidence=f"Measured response time was {elapsed_ms} ms (> 2,500 ms).",
            )
        )
    elif elapsed_ms > 1200:
        findings.append(
            AuditFinding(
                id="slow-response-elevated",
                category="Performance",
                title="Elevated Page Response Latency",
                severity="Medium",
                evidence=f"Measured response time was {elapsed_ms} ms (> 1,200 ms).",
            )
        )
    if not https_used:
        findings.append(
            AuditFinding(
                id="no-https",
                category="HTTPS & Redirects",
                title="Unencrypted HTTP Connection",
                severity="High",
                evidence=f"Final URL uses HTTP instead of HTTPS: {final_url}",
            )
        )
    if redirect_count >= 3:
        findings.append(
            AuditFinding(
                id="excessive-redirects",
                category="HTTPS & Redirects",
                title="Long Redirect Chain",
                severity="Low",
                evidence=f"Followed {redirect_count} redirects: {' -> '.join(redirect_chain)}",
            )
        )
    if broken_links:
        findings.append(
            AuditFinding(
                id="broken-links",
                category="Links",
                title=f"Broken Same-Domain Links Detected ({len(broken_links)})",
                severity="High" if len(broken_links) >= 3 else "Medium",
                evidence="; ".join(f"{b['url']} ({b['reason']})" for b in broken_links[:3]),
            )
        )
    if missing_alt_count > 0:
        findings.append(
            AuditFinding(
                id="missing-alt",
                category="Accessibility",
                title="Images Missing Alt Attributes",
                severity="Medium",
                evidence=f"{missing_alt_count} of {len(images)} <img> elements lack an alt attribute.",
            )
        )
    if not has_viewport_meta:
        findings.append(
            AuditFinding(
                id="missing-viewport",
                category="Metadata",
                title="Missing Mobile Viewport Meta Tag",
                severity="Medium",
                evidence='No <meta name="viewport"> found in HTML document.',
            )
        )
    if not has_lang_attr:
        findings.append(
            AuditFinding(
                id="missing-lang",
                category="Accessibility",
                title="Missing Document Language Attribute",
                severity="Low",
                evidence="Root <html> element lacks a lang attribute.",
            )
        )
    if forms_without_labels > 0:
        findings.append(
            AuditFinding(
                id="form-accessibility",
                category="Forms",
                title="Form Inputs Missing Accessible Labels",
                severity="Medium",
                evidence=f"{forms_without_labels} of {len(forms)} form(s) have unlabeled inputs.",
            )
        )

    has_critical = any(f.severity == "Critical" for f in findings)
    has_degraded = any(f.severity == "High" for f in findings) or sum(
        1 for f in findings if f.severity == "Medium"
    ) >= 2
    health_status = "Critical" if has_critical else ("Degraded" if has_degraded else "Healthy")
    health_summary = (
        f"All passive checks passed on {final_url} (HTTP {status_code}, {elapsed_ms} ms)."
        if not findings
        else f"Completed passive audit on {final_url} (HTTP {status_code}, {elapsed_ms} ms) with {len(findings)} finding(s)."
    )

    return WebsiteAuditResult(
        url=validated_url,
        final_url=final_url,
        category=category,
        available=available,
        status_code=status_code,
        response_time_ms=elapsed_ms,
        page_title=page_title,
        https_used=https_used,
        redirect_count=redirect_count,
        redirect_chain=redirect_chain,
        broken_links=broken_links,
        checked_links_count=len(links_to_check),
        total_links_found=total_links_found,
        missing_alt_count=missing_alt_count,
        total_images_count=len(images),
        has_viewport_meta=has_viewport_meta,
        viewport_content=viewport_content,
        forms_count=len(forms),
        forms_without_labels_count=forms_without_labels,
        has_lang_attr=has_lang_attr,
        findings=findings,
        health_summary=health_summary,
        health_status=health_status,
        scanned_at=scanned_at,
    )
