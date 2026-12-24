"""
phish-check: analyze a URL or a raw email for phishing indicators.

    got phish-check --url "http://paypa1-secure.xyz/login"
    got phish-check --email-file suspicious.eml
    got phish-check --email-file suspicious.eml --format json
"""

from pathlib import Path

import click

from godsent_toolkit.config import get_section
from godsent_toolkit.logger import get_logger
from godsent_toolkit.output import render, status
from godsent_toolkit.phishing_lib import analyze_email, analyze_url_standalone

log = get_logger("phishing")


def register(cli_group):
    @cli_group.command("phish-check")
    @click.option("--url", "url", default=None, help="A single URL to analyze.")
    @click.option(
        "--email-file", "email_file",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        default=None,
        help="Path to a raw email (.eml) file to analyze.",
    )
    @click.pass_context
    def phish_check(ctx, url, email_file):
        """Check a URL or raw email (.eml) for phishing indicators."""
        if not url and not email_file:
            raise click.UsageError("Provide either --url or --email-file.")
        if url and email_file:
            raise click.UsageError("Provide only one of --url or --email-file, not both.")

        cfg = ctx.obj["config"]
        phishing_cfg = get_section(cfg, "phishing")
        fmt = get_section(cfg, "general").get("output_format", "table")

        if url:
            log.debug("Analyzing URL: %s", url)
            result = analyze_url_standalone(url, phishing_cfg)
        else:
            log.debug("Analyzing email file: %s", email_file)
            raw = email_file.read_text(encoding="utf-8", errors="replace")
            result = analyze_email(raw, phishing_cfg)

        status(f"Subject/target: {result.subject}", level="info")
        status(f"Score: {result.score}/100 — {result.verdict}",
               level="error" if result.score >= 60 else
               "warn" if result.score >= 25 else "ok")

        output = render(result.to_rows(), fmt=fmt, title="phish-check findings")
        if output:
            click.echo(output)
