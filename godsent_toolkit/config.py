"""
Shared config loader.

Config precedence (highest wins):
  1. --config <path> flag passed on the command line
  2. ./godsent_toolkit.yaml  (project-local config, if run from a repo)
  3. ~/.godsent_toolkit/config.yaml  (user-level config)
  4. built-in defaults below

Any module (phishing checker, OSINT lookup, etc.) can pull its own
section out of the merged config via get_section().
"""

from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "general": {
        "output_format": "table",   # table | json | csv
        "timeout_seconds": 10,
    },
    "phishing": {
        "suspicious_tlds": [".zip", ".mov", ".xyz", ".top", ".click", ".work", ".gq"],
        "url_shorteners": [
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
            "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
        ],
        # brand -> list of its actual official domains. A link that LOOKS
        # like the brand but isn't one of these is what we flag — we are
        # not trying to detect every brand in the world, just the common
        # impersonation targets.
        "brand_domains": {
            "paypal": ["paypal.com"],
            "google": ["google.com", "accounts.google.com"],
            "microsoft": ["microsoft.com", "live.com", "office.com"],
            "apple": ["apple.com", "icloud.com"],
            "amazon": ["amazon.com"],
            "facebook": ["facebook.com", "fb.com"],
            "instagram": ["instagram.com"],
            "whatsapp": ["whatsapp.com"],
            "netflix": ["netflix.com"],
            "bankofamerica": ["bankofamerica.com"],
            "chase": ["chase.com"],
            "dhl": ["dhl.com"],
        },
        "brand_similarity_threshold": 0.75,
        "max_normal_subdomains": 3,
        "max_normal_hyphens": 2,
        "urgency_keywords": [
            "verify your account", "account suspended", "act now",
            "urgent action required", "confirm your identity",
            "unusual activity", "click immediately", "password expires",
            "payment failed", "limited time", "your account will be closed",
            "security alert", "unauthorized login",
        ],
        "dangerous_attachment_extensions": [
            ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".jar", ".msi",
        ],
    },
    "osint": {
        "request_timeout_seconds": 6,
        "user_agent": "godsent-omezurike-toolkit/0.1 (+osint-module)",
        # Each probe: a platform name, a URL template, and how to tell
        # "exists" from "doesn't exist". method is one of:
        #   "status_404_means_absent"   -> 200 = exists, 404 = doesn't
        #   "contains_text_means_absent" -> page returns 200 either way,
        #                                    but a known marker string
        #                                    appears only on the "not
        #                                    found" page
        "username_probes": [
            {
                "platform": "GitHub",
                "url": "https://github.com/{username}",
                "method": "status_404_means_absent",
            },
            {
                "platform": "GitHub API",
                "url": "https://api.github.com/users/{username}",
                "method": "status_404_means_absent",
            },
            {
                "platform": "Reddit",
                "url": "https://www.reddit.com/user/{username}/about.json",
                "method": "status_404_means_absent",
            },
            {
                "platform": "Instagram",
                "url": "https://www.instagram.com/{username}/",
                "method": "contains_text_means_absent",
                "absent_marker": "Sorry, this page isn't available",
            },
            {
                "platform": "X (Twitter)",
                "url": "https://x.com/{username}",
                "method": "contains_text_means_absent",
                "absent_marker": "This account doesn't exist",
            },
        ],
        # Small curated list for the offline disposable-email check.
        # Not exhaustive — new disposable providers appear constantly —
        # but catches the common/long-lived ones.
        "disposable_email_domains": [
            "mailinator.com", "tempmail.com", "10minutemail.com",
            "guerrillamail.com", "yopmail.com", "trashmail.com",
            "getnada.com", "dispostable.com", "throwawaymail.com",
            "fakeinbox.com", "sharklasers.com", "maildrop.cc",
            "mohmal.com", "emailondeck.com", "moakt.com",
        ],
    },
    "vuln_explainer": {
        "model": "claude-sonnet-4-6",
        "max_tokens": 1500,
        "api_key_env_var": "ANTHROPIC_API_KEY",
    },
}

USER_CONFIG_PATH = Path.home() / ".godsent_toolkit" / "config.yaml"
LOCAL_CONFIG_PATH = Path.cwd() / "godsent_toolkit.yaml"


def _deep_merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Config file {path} must contain a YAML mapping.")
    return data


def load_config(explicit_path: str | None = None) -> dict[str, Any]:
    """Merge defaults -> user config -> local config -> explicit --config."""
    cfg = dict(DEFAULT_CONFIG)
    cfg = _deep_merge(cfg, _load_yaml(USER_CONFIG_PATH))
    cfg = _deep_merge(cfg, _load_yaml(LOCAL_CONFIG_PATH))
    if explicit_path:
        cfg = _deep_merge(cfg, _load_yaml(Path(explicit_path)))
    return cfg


def get_section(cfg: dict[str, Any], section: str) -> dict[str, Any]:
    """Convenience accessor a command module calls for its own config block."""
    return cfg.get(section, {})
