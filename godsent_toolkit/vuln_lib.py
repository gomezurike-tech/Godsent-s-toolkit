"""
AI vulnerability explainer.

Takes a CVE ID, a code/config snippet, or a free-text description, and
asks an Anthropic model to explain: what the vulnerability class is,
why it's exploitable, likely impact, and remediation steps.

Deliberately does NOT fetch live CVE data (e.g. from the NVD API) —
that's a separate, reasonable feature to add later, but this module's
job is explanation, not a CVE database client. For a CVE ID with no
snippet, it asks the model to explain the vulnerability class the ID
is known for, clearly caveated as not a live, verified lookup.

Requires the user's OWN Anthropic API key in the environment (see
api_key_env_var in config) — this toolkit does not ship or proxy one.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

import requests

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

SYSTEM_PROMPT = (
    "You are a security analyst explaining a vulnerability to another "
    "security practitioner. Be precise and technical but clear. "
    "Structure your answer under these exact headings: "
    "'Vulnerability class', 'Why it's exploitable', 'Likely impact', "
    "'Remediation'. If you are not confident about specifics (e.g. "
    "exact CVE details you cannot verify live), say so explicitly "
    "rather than inventing specifics."
)


class ExplainerError(Exception):
    """Raised for user-facing failures: missing API key, network error, bad response."""


def classify_input(value: str) -> str:
    """Returns 'cve_id' or 'free_text' depending on what was given."""
    return "cve_id" if _CVE_RE.match(value.strip()) else "free_text"


def build_prompt(value: str, input_kind: str) -> str:
    if input_kind == "cve_id":
        return (
            f"Explain the vulnerability {value.strip().upper()}. "
            f"If you're not certain of the exact details of this specific "
            f"CVE, say so, and explain the general vulnerability class it "
            f"is commonly associated with instead of guessing specifics."
        )
    return (
        f"Explain the security vulnerability in the following "
        f"description / code / config:\n\n{value.strip()}"
    )


ClaudeCaller = Callable[[str, str, str, int], str]


def _default_claude_caller(system_prompt: str, user_prompt: str, model: str, max_tokens: int) -> str:
    """
    Real network call to the Anthropic Messages API, using the user's
    own API key from the environment. Kept as a standalone function
    (rather than inlined) so tests can substitute a fake caller and
    exercise prompt-building / output-formatting without hitting the
    network or needing a real key.
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise ExplainerError(
            "No ANTHROPIC_API_KEY found in your environment. Set it with:\n"
            "  export ANTHROPIC_API_KEY=sk-ant-...\n"
            "Get a key at https://console.anthropic.com/"
        )

    try:
        resp = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": model,
                "max_tokens": max_tokens,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            },
            timeout=30,
        )
    except requests.exceptions.RequestException as exc:
        raise ExplainerError(f"Network error calling Anthropic API: {exc}") from exc

    if resp.status_code != 200:
        raise ExplainerError(
            f"Anthropic API returned HTTP {resp.status_code}: {resp.text[:300]}"
        )

    data = resp.json()
    text_blocks = [b["text"] for b in data.get("content", []) if b.get("type") == "text"]
    if not text_blocks:
        raise ExplainerError("API response contained no text content.")
    return "\n".join(text_blocks)


def explain(
    value: str,
    cfg: dict[str, Any],
    claude_caller: ClaudeCaller = _default_claude_caller,
) -> dict[str, str]:
    """
    Returns {"input_kind": ..., "prompt": ..., "explanation": ...}.
    claude_caller is injectable for testing without hitting the network.
    """
    input_kind = classify_input(value)
    prompt = build_prompt(value, input_kind)
    model = cfg.get("model", "claude-sonnet-4-6")
    max_tokens = cfg.get("max_tokens", 1500)

    explanation = claude_caller(SYSTEM_PROMPT, prompt, model, max_tokens)

    return {
        "input_kind": input_kind,
        "prompt": prompt,
        "explanation": explanation,
    }
