"""
OSINT lookup checks — username presence across platforms, email
format/disposable-domain checks, and phone number validation.

Honesty about limits, since OSINT tooling is notorious for silently
being wrong:
- Username probes make real HTTP requests. Many platforms rate-limit,
  block scripted requests, or change their "not found" page without
  notice — a probe can come back "unknown" (not "absent") when a
  request is blocked, and that is reported as its own status rather
  than guessed as a yes/no.
- Email checking here is format + disposable-domain-list only. There
  is no live mailbox verification (SMTP probing for "does this inbox
  exist" is unreliable, often against mail providers' terms, and easy
  to mistake for spam/abuse tooling) and no breach-database lookup
  (that needs a paid API and a key you'd supply yourself).
- Phone validation is fully offline (uses the `phonenumbers` library's
  bundled numbering-plan metadata) — no carrier/line lookup against a
  live service.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import phonenumbers
import requests
from phonenumbers import carrier as phone_carrier
from phonenumbers import geocoder, number_type

from godsent_toolkit.findings import Finding

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------------------------
# Username probes
# --------------------------------------------------------------------------

@dataclass
class ProbeResult:
    platform: str
    url: str
    status: str  # "found" | "not_found" | "unknown"
    detail: str


def check_username(username: str, probes_cfg: list[dict[str, Any]],
                    timeout: int, user_agent: str) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    headers = {"User-Agent": user_agent}

    for probe in probes_cfg:
        platform = probe["platform"]
        url = probe["url"].format(username=username)
        method = probe["method"]

        try:
            resp = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        except requests.exceptions.RequestException as exc:
            results.append(ProbeResult(
                platform, url, "unknown",
                f"Request failed ({type(exc).__name__}) — network may be "
                f"blocked, or the platform rejected the request.",
            ))
            continue

        if method == "status_404_means_absent":
            if resp.status_code == 404:
                results.append(ProbeResult(platform, url, "not_found", "HTTP 404"))
            elif resp.status_code == 200:
                results.append(ProbeResult(platform, url, "found", "HTTP 200"))
            else:
                results.append(ProbeResult(
                    platform, url, "unknown",
                    f"Unexpected HTTP {resp.status_code} — platform may be "
                    f"rate-limiting or blocking automated requests.",
                ))

        elif method == "contains_text_means_absent":
            marker = probe.get("absent_marker", "")
            if resp.status_code != 200:
                results.append(ProbeResult(
                    platform, url, "unknown",
                    f"Unexpected HTTP {resp.status_code}.",
                ))
            elif marker and marker in resp.text:
                results.append(ProbeResult(platform, url, "not_found", "Absent-page marker found"))
            else:
                results.append(ProbeResult(platform, url, "found", "HTTP 200, no absent-marker"))

        else:
            results.append(ProbeResult(platform, url, "unknown", f"Unknown probe method: {method}"))

    return results


def username_results_to_rows(results: list[ProbeResult]) -> list[dict[str, Any]]:
    if not results:
        return [{"platform": "-", "status": "-", "detail": "No probes configured"}]
    status_order = {"found": 0, "unknown": 1, "not_found": 2}
    return [
        {"platform": r.platform, "status": r.status, "detail": r.detail}
        for r in sorted(results, key=lambda r: status_order.get(r.status, 9))
    ]


# --------------------------------------------------------------------------
# Email checks (offline: format + disposable-domain list)
# --------------------------------------------------------------------------

def check_email(address: str, disposable_domains: list[str]) -> list[Finding]:
    findings: list[Finding] = []

    if not _EMAIL_RE.match(address):
        findings.append(Finding(
            "invalid_format", "high",
            f"'{address}' does not look like a well-formed email address.",
        ))
        return findings

    domain = address.rsplit("@", 1)[-1].lower()
    if domain in {d.lower() for d in disposable_domains}:
        findings.append(Finding(
            "disposable_domain", "medium",
            f"Domain '{domain}' is a known disposable/temporary email "
            f"provider — common for throwaway signups or avoiding "
            f"traceability.",
        ))
    else:
        findings.append(Finding(
            "domain_check", "low",
            f"Domain '{domain}' is not in the local disposable-provider "
            f"list (format valid; no live mailbox or breach-database "
            f"check performed).",
        ))

    return findings


# --------------------------------------------------------------------------
# Phone checks (fully offline via the phonenumbers library)
# --------------------------------------------------------------------------

def check_phone(raw_number: str, default_region: str | None = None) -> list[Finding]:
    findings: list[Finding] = []

    try:
        parsed = phonenumbers.parse(raw_number, default_region)
    except phonenumbers.NumberParseException as exc:
        findings.append(Finding(
            "parse_error", "high",
            f"Could not parse '{raw_number}' as a phone number ({exc}). "
            f"Try including a country code, e.g. +234... or +1....",
        ))
        return findings

    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)
    region = geocoder.description_for_number(parsed, "en") or "Unknown region"
    carrier_name = phone_carrier.name_for_number(parsed, "en") or "Unknown/not available"
    line_type = _line_type_name(number_type(parsed))
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)

    findings.append(Finding(
        "format_check",
        "low" if valid else "medium",
        f"{e164} — valid={valid}, possible={possible}, region={region}, "
        f"line_type={line_type}, carrier={carrier_name}.",
    ))

    if not valid:
        findings.append(Finding(
            "invalid_number", "medium",
            "Number does not match a valid allocated range for its "
            "country/region — could be mistyped, fabricated, or simply "
            "not (yet) allocated.",
        ))

    return findings


def _line_type_name(type_enum: int) -> str:
    names = {
        phonenumbers.PhoneNumberType.FIXED_LINE: "fixed_line",
        phonenumbers.PhoneNumberType.MOBILE: "mobile",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
        phonenumbers.PhoneNumberType.TOLL_FREE: "toll_free",
        phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium_rate",
        phonenumbers.PhoneNumberType.SHARED_COST: "shared_cost",
        phonenumbers.PhoneNumberType.VOIP: "voip",
        phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal_number",
        phonenumbers.PhoneNumberType.PAGER: "pager",
        phonenumbers.PhoneNumberType.UAN: "uan",
        phonenumbers.PhoneNumberType.UNKNOWN: "unknown",
    }
    return names.get(type_enum, "unknown")
