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

DEFAULT_REQUEST_TIMEOUT = 10.0
DEFAULT_MAX_BYTES = 1_500_000
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_HTTP_HEADERS = {
    "User-Agent": "PortalPulseAI-PassiveAuditor/1.0 (+https://github.com/portalpulse-ai)",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}


class URLValidationError(ValueError):
    """Raised when a URL fails scheme or SSRF safety validation."""


class DNSResolutionError(ValueError):
    """Raised when DNS resolution fails for a public hostname."""


class ConnectionFailureError(RuntimeError):
    """Raised when an HTTP/TLS transport connection fails or times out."""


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


def _resolve_public_ips(hostname: str, port: int) -> List[str]:
    """Resolve hostname via socket.getaddrinfo with IPv4 fallback and transient retry."""
    last_exc: Optional[OSError] = None
    families = (socket.AF_UNSPEC, socket.AF_INET)

    for attempt in range(2):
        for family in families:
            try:
                infos = socket.getaddrinfo(
                    hostname,
                    port,
                    family=family,
                    type=socket.SOCK_STREAM,
                )
                ips = [info[4][0] for info in infos if info and len(info) > 4 and info[4]]
                if ips:
                    return ips
            except socket.gaierror as exc:
                last_exc = exc
        if attempt == 0:
            time.sleep(0.15)

    raise DNSResolutionError(f"DNS resolution failed for {hostname}: {last_exc}")


def validate_public_http_url(raw_url: str) -> str:
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise URLValidationError("Only http:// and https:// URLs are allowed.")
    raw_host = (parsed.hostname or "").rstrip(".").lower()
    if not raw_host:
        raise URLValidationError("URL hostname is missing.")

    try:
        hostname = raw_host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise URLValidationError(f"Invalid hostname encoding: {raw_host}") from exc

    if (
        hostname in BLOCKED_HOSTS
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
        or hostname.endswith(".localhost")
    ):
        raise URLValidationError(f"Blocked local or internal hostname: {hostname}")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if is_private_or_reserved_ip(hostname):
            raise URLValidationError(f"Blocked private or reserved IP address: {hostname}")
        return url

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resolved_ips = _resolve_public_ips(hostname, port)

    for resolved_ip in resolved_ips:
        if is_private_or_reserved_ip(resolved_ip):
            raise URLValidationError(
                f"DNS for {hostname} resolved to restricted address {resolved_ip}; blocked."
            )
    return url


def _is_dns_exception(exc: BaseException) -> bool:
    seen = set()
    cur: Optional[BaseException] = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, socket.gaierror):
            return True
        msg = str(cur).lower()
        if (
            "nameresolutionerror" in msg
            or "name or service not known" in msg
            or "temporary failure in name resolution" in msg
            or "getaddrinfo failed" in msg
            or getattr(cur, "errno", None)
            in (getattr(socket, "EAI_AGAIN", -3), getattr(socket, "EAI_NONAME", -2))
        ):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def safe_passive_fetch(
    raw_url: str,
    method: str = "GET",
    timeout: float = DEFAULT_REQUEST_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> Tuple[str, int, str, List[str], int]:
    current_url = validate_public_http_url(raw_url)
    redirect_chain = [current_url]
    started = time.perf_counter()

    for hop in range(max_redirects + 1):
        try:
            resp = requests.request(
                method=method,
                url=current_url,
                headers=DEFAULT_HTTP_HEADERS,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
        except requests.exceptions.RequestException as exc:
            if _is_dns_exception(exc):
                host = urlparse(current_url).hostname or current_url
                raise DNSResolutionError(f"DNS resolution failed for {host}: {exc}") from exc
            raise ConnectionFailureError(f"Connection failed for {current_url}: {exc}") from exc

        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location")
            resp.close()
            if not loc:
                raise ConnectionFailureError(
                    f"Redirect ({resp.status_code}) missing Location header at {current_url}."
                )
            if hop == max_redirects:
                raise ConnectionFailureError(
                    f"Exceeded maximum redirects ({max_redirects}) from {redirect_chain[0]}."
                )
            next_url = urljoin(current_url, loc)
            current_url = validate_public_http_url(next_url)
            redirect_chain.append(current_url)
            continue

        chunks = []
        total = 0
        try:
            if method == "GET":
                for chunk in resp.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    if total + len(chunk) > max_bytes:
                        chunks.append(chunk[: max_bytes - total])
                        break
                    chunks.append(chunk)
                    total += len(chunk)
        except requests.exceptions.RequestException as exc:
            raise ConnectionFailureError(f"Response read failed for {current_url}: {exc}") from exc
        finally:
            resp.close()

        body = b"".join(chunks).decode("utf-8", errors="replace")
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return current_url, resp.status_code, body, redirect_chain, elapsed_ms

    raise ConnectionFailureError("Redirect loop exceeded limit.")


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
    clean_url = raw_url.strip()

    try:
        final_url, status_code, html, redirect_chain, elapsed_ms = safe_passive_fetch(
            clean_url, method="GET", timeout=DEFAULT_REQUEST_TIMEOUT
        )
    except URLValidationError:
        raise
    except (DNSResolutionError, ConnectionFailureError) as exc:
        finding = AuditFinding(
            id="avail-unreachable",
            category="Availability",
            title="Website Unreachable or Timed Out",
            severity="Critical",
            evidence=str(exc),
        )
        return WebsiteAuditResult(
            url=clean_url,
            final_url=clean_url,
            category=category,
            available=False,
            status_code=None,
            response_time_ms=0,
            page_title="Unavailable",
            https_used=clean_url.startswith("https://"),
            redirect_count=0,
            redirect_chain=[clean_url],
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
            health_summary=f"Target {clean_url} unreachable: {exc}",
            health_status="Critical",
            scanned_at=scanned_at,
        )

    validated_url = redirect_chain[0]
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
