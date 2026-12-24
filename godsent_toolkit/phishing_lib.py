"""
Phishing-indicator analysis.

Deliberately does NOT perform its own live SPF/DKIM/DMARC validation or
DNS/WHOIS lookups — those need network access this toolkit shouldn't
assume it has, and re-implementing email authentication is its own can
of worms. Instead, for raw emails, it reads the `Authentication-Results`
header that the receiving mail server already added (this is the
standard, practical approach — mail clients and real anti-phishing
filters do the same, trusting upstream validation rather than
re-deriving it).

Everything here works offline on text you already have: a URL string,
or raw email source (.eml-style, headers + body).
"""

from __future__ import annotations

import ipaddress
import re
from difflib import SequenceMatcher
from email import message_from_string
from email.message import Message
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from godsent_toolkit.findings import AnalysisResult, Finding

# --------------------------------------------------------------------------
# URL-level checks
# --------------------------------------------------------------------------

_IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _is_ip_literal(host: str) -> bool:
    host = host.strip("[]")  # strip IPv6 brackets if present
    if _IPV4_RE.match(host):
        try:
            ipaddress.IPv4Address(host)
            return True
        except ValueError:
            return False
    try:
        ipaddress.IPv6Address(host)
        return True
    except ValueError:
        return False


def _registrable_domain(host: str) -> str:
    """
    Best-effort "last two labels" domain extraction without a public-suffix
    list (no network dependency). Good enough to compare against our small
    known-brand-domains list; not a substitute for a real PSL for edge
    cases like co.uk, but those aren't in scope for this check.
    """
    labels = host.lower().strip(".").split(".")
    if len(labels) < 2:
        return host.lower()
    return ".".join(labels[-2:])


def analyze_url(url: str, phishing_cfg: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []

    if "://" not in url:
        url = "http://" + url  # tolerate bare domains/paths

    parts = urlsplit(url)
    host = parts.hostname or ""
    netloc = parts.netloc or ""

    if not host:
        return [Finding("url_parse", "medium", f"Could not parse a host from: {url!r}")]

    # userinfo "@" trick: https://real-looking-text@evil.com/
    if "@" in netloc:
        visible_part, _, actual_host_part = netloc.rpartition("@")
        findings.append(Finding(
            "userinfo_trick", "high",
            f"URL contains '@' before the real host — text before it "
            f"({visible_part!r}) can be used to disguise the true "
            f"destination ({actual_host_part!r}).",
        ))

    if _is_ip_literal(host):
        findings.append(Finding(
            "ip_literal_host", "high",
            f"Host is a raw IP address ({host}) rather than a domain name.",
        ))

    if "xn--" in host.lower():
        findings.append(Finding(
            "punycode_host", "high",
            f"Host contains punycode ({host}) — often used for lookalike "
            f"domains with non-Latin characters that visually mimic a "
            f"real brand (homograph attack).",
        ))

    suspicious_tlds = phishing_cfg.get("suspicious_tlds", [])
    if any(host.lower().endswith(tld) for tld in suspicious_tlds):
        findings.append(Finding(
            "suspicious_tld", "medium",
            f"Domain uses a TLD commonly abused in phishing campaigns ({host}).",
        ))

    shorteners = phishing_cfg.get("url_shorteners", [])
    if host.lower() in shorteners:
        findings.append(Finding(
            "url_shortener", "medium",
            f"URL uses a shortener ({host}) which hides the real destination.",
        ))

    subdomain_count = max(0, host.count(".") - 1)
    max_subs = phishing_cfg.get("max_normal_subdomains", 3)
    if subdomain_count > max_subs:
        findings.append(Finding(
            "excessive_subdomains", "low",
            f"Host has {subdomain_count} subdomain levels ({host}), "
            f"sometimes used to bury a real domain or impersonate one "
            f"(e.g. 'paypal.com.login-secure.example.net').",
        ))

    hyphens = host.count("-")
    max_hyphens = phishing_cfg.get("max_normal_hyphens", 2)
    if hyphens > max_hyphens:
        findings.append(Finding(
            "excessive_hyphens", "low",
            f"Host has {hyphens} hyphens ({host}), a pattern common in "
            f"generated lookalike domains.",
        ))

    # Brand-lookalike check.
    #
    # Compare the brand name against each hyphen/dot-separated TOKEN of the
    # host, not the whole first label — typosquats like "paypa1-secure-
    # login.xyz" score low against the full label (extra words dilute the
    # ratio) but score high ("paypa1" vs "paypal" = 0.83) token-by-token,
    # which is what actually catches the substitution.
    domain = _registrable_domain(host)
    threshold = phishing_cfg.get("brand_similarity_threshold", 0.75)
    brand_domains: dict[str, list[str]] = phishing_cfg.get("brand_domains", {})
    host_tokens = re.split(r"[.-]", host.lower())
    for brand, official_domains in brand_domains.items():
        official_domains_lower = [d.lower() for d in official_domains]
        if domain in official_domains_lower or host.lower() in official_domains_lower:
            continue  # it IS the real domain, nothing to flag

        brand_in_host = brand in host.lower()
        best_token, best_similarity = "", 0.0
        for token in host_tokens:
            if not token:
                continue
            ratio = SequenceMatcher(None, brand, token).ratio()
            if ratio > best_similarity:
                best_token, best_similarity = token, ratio

        if brand_in_host or best_similarity >= threshold:
            findings.append(Finding(
                "brand_lookalike", "high",
                f"Host ({host}) resembles '{brand}' — segment '{best_token}' "
                f"has similarity={best_similarity:.2f} — but is not one of "
                f"its known official domains ({', '.join(official_domains)}).",
            ))

    return findings


# --------------------------------------------------------------------------
# HTML body parsing — find <a href=...>display text</a> mismatches
# --------------------------------------------------------------------------

class _AnchorExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.anchors: list[tuple[str, str]] = []  # (href, display_text)
        self._current_href: str | None = None
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self._current_href = href
                self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._current_href is not None:
            self.anchors.append((self._current_href, "".join(self._current_text).strip()))
            self._current_href = None
            self._current_text = []


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+")


def find_anchor_mismatches(html_body: str) -> list[Finding]:
    """Flag <a href=X>text that looks like a different domain Y</a>."""
    findings: list[Finding] = []
    parser = _AnchorExtractor()
    parser.feed(html_body)

    for href, display_text in parser.anchors:
        text_url_match = _URL_IN_TEXT_RE.search(display_text)
        if not text_url_match:
            continue
        displayed_host = urlsplit(
            text_url_match.group() if "://" in text_url_match.group()
            else "http://" + text_url_match.group()
        ).hostname or ""
        actual_host = urlsplit(href if "://" in href else "http://" + href).hostname or ""
        if displayed_host and actual_host and displayed_host.lower() != actual_host.lower():
            findings.append(Finding(
                "anchor_text_mismatch", "high",
                f"Link text displays '{displayed_host}' but actually points "
                f"to '{actual_host}'.",
            ))
    return findings


def extract_urls_from_text(text: str) -> list[str]:
    return _URL_IN_TEXT_RE.findall(text)


# --------------------------------------------------------------------------
# Email-level checks (headers + body)
# --------------------------------------------------------------------------

def _domain_of(address: str) -> str:
    _, addr = parseaddr(address)
    return addr.split("@")[-1].lower() if "@" in addr else ""


def _get_body_text_and_html(msg: Message) -> tuple[str, str]:
    text_parts, html_parts = [], []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            try:
                payload = part.get_payload(decode=True)
                charset = part.get_content_charset() or "utf-8"
                content = (
                    payload.decode(charset, errors="replace")
                    if isinstance(payload, bytes) else ""
                )
            except Exception:
                content = ""
            if ctype == "text/plain":
                text_parts.append(content)
            elif ctype == "text/html":
                html_parts.append(content)
    else:
        try:
            payload = msg.get_payload(decode=True)
            charset = msg.get_content_charset() or "utf-8"
            content = (
                payload.decode(charset, errors="replace")
                if isinstance(payload, bytes) else str(msg.get_payload())
            )
        except Exception:
            content = str(msg.get_payload())
        if msg.get_content_type() == "text/html":
            html_parts.append(content)
        else:
            text_parts.append(content)
    return "\n".join(text_parts), "\n".join(html_parts)


def _check_auth_results(msg: Message) -> list[Finding]:
    findings = []
    auth_header = msg.get("Authentication-Results", "")
    if not auth_header:
        findings.append(Finding(
            "no_auth_results_header", "low",
            "No Authentication-Results header present — this message may "
            "not have passed through a mail server that checks SPF/DKIM/"
            "DMARC, or the header was stripped. Treat sender identity with "
            "extra caution.",
        ))
        return findings

    lowered = auth_header.lower()
    for mechanism in ("spf", "dkim", "dmarc"):
        match = re.search(rf"{mechanism}=(\w+)", lowered)
        if match and match.group(1) not in ("pass",):
            findings.append(Finding(
                f"{mechanism}_fail", "high",
                f"{mechanism.upper()} result is '{match.group(1)}' "
                f"(not 'pass') per the Authentication-Results header.",
            ))
    return findings


def _check_header_mismatches(msg: Message) -> list[Finding]:
    findings = []
    from_domain = _domain_of(msg.get("From", ""))
    reply_to = msg.get("Reply-To")
    return_path = msg.get("Return-Path")

    if reply_to:
        reply_domain = _domain_of(reply_to)
        if reply_domain and from_domain and reply_domain != from_domain:
            findings.append(Finding(
                "reply_to_mismatch", "medium",
                f"Reply-To domain ({reply_domain}) differs from From "
                f"domain ({from_domain}) — replies go somewhere other "
                f"than the apparent sender.",
            ))

    if return_path:
        return_domain = _domain_of(return_path)
        if return_domain and from_domain and return_domain != from_domain:
            findings.append(Finding(
                "return_path_mismatch", "low",
                f"Return-Path domain ({return_domain}) differs from From "
                f"domain ({from_domain}). Can be legitimate (e.g. bulk "
                f"mail senders) but worth noting alongside other signals.",
            ))

    display_name, _addr = parseaddr(msg.get("From", ""))
    if display_name:
        for brand in ("paypal", "amazon", "microsoft", "apple", "bank"):
            if brand in display_name.lower() and brand not in from_domain:
                findings.append(Finding(
                    "display_name_spoof", "high",
                    f"From display name ('{display_name}') references "
                    f"'{brand}' but the actual sending domain is "
                    f"'{from_domain}'.",
                ))
    return findings


def _check_attachments(msg: Message, dangerous_exts: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if not msg.is_multipart():
        return findings
    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        lower = filename.lower()
        if any(lower.endswith(ext) for ext in dangerous_exts):
            findings.append(Finding(
                "dangerous_attachment", "high",
                f"Attachment '{filename}' has a file extension commonly "
                f"used to deliver malware.",
            ))
    return findings


def _check_urgency_language(subject: str, body_text: str, keywords: list[str]) -> list[Finding]:
    findings = []
    haystack = f"{subject}\n{body_text}".lower()
    hits = [kw for kw in keywords if kw in haystack]
    if hits:
        findings.append(Finding(
            "urgency_language", "medium",
            f"Message uses urgency/pressure phrasing commonly seen in "
            f"phishing: {', '.join(repr(h) for h in hits[:4])}"
            + (f" (+{len(hits) - 4} more)" if len(hits) > 4 else "") + ".",
        ))
    return findings


def analyze_email(raw_email: str, phishing_cfg: dict[str, Any]) -> AnalysisResult:
    msg = message_from_string(raw_email)
    subject = msg.get("Subject", "(no subject)")

    findings: list[Finding] = []
    findings += _check_auth_results(msg)
    findings += _check_header_mismatches(msg)
    findings += _check_attachments(msg, phishing_cfg.get("dangerous_attachment_extensions", []))

    body_text, body_html = _get_body_text_and_html(msg)
    findings += _check_urgency_language(
        subject, body_text, phishing_cfg.get("urgency_keywords", [])
    )

    if body_html:
        findings += find_anchor_mismatches(body_html)

    urls = set(extract_urls_from_text(body_text)) | {
        href for href, _ in _extract_anchor_hrefs(body_html)
    }
    for url in urls:
        for f in analyze_url(url, phishing_cfg):
            f.detail = f"[in URL {url}] {f.detail}"
            findings.append(f)

    return AnalysisResult(subject=subject, findings=findings)


def _extract_anchor_hrefs(html_body: str) -> list[tuple[str, str]]:
    if not html_body:
        return []
    parser = _AnchorExtractor()
    parser.feed(html_body)
    return parser.anchors


def analyze_url_standalone(url: str, phishing_cfg: dict[str, Any]) -> AnalysisResult:
    findings = analyze_url(url, phishing_cfg)
    return AnalysisResult(subject=url, findings=findings)
