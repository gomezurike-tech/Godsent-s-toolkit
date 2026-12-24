"""
osint: username presence probes, email format/disposable checks, phone
number validation.

    got osint username johndoe
    got osint email someone@mailinator.com
    got osint phone "+2348012345678"
    got osint phone "08012345678" --region NG
"""

import click

from godsent_toolkit.config import get_section
from godsent_toolkit.findings import AnalysisResult
from godsent_toolkit.logger import get_logger
from godsent_toolkit.osint_lib import (
    check_email,
    check_phone,
    check_username,
    username_results_to_rows,
)
from godsent_toolkit.output import render, status

log = get_logger("osint")


def register(cli_group):
    @cli_group.group("osint")
    def osint_group():
        """OSINT lookups: username / email / phone."""

    @osint_group.command("username")
    @click.argument("username")
    @click.pass_context
    def username_cmd(ctx, username):
        """Probe a handful of platforms for a given username."""
        cfg = ctx.obj["config"]
        osint_cfg = get_section(cfg, "osint")
        fmt = get_section(cfg, "general").get("output_format", "table")

        status(f"Checking username '{username}' across {len(osint_cfg.get('username_probes', []))} platforms...",
               level="info")
        log.debug("Running username probes for %s", username)
        results = check_username(
            username,
            osint_cfg.get("username_probes", []),
            timeout=osint_cfg.get("request_timeout_seconds", 6),
            user_agent=osint_cfg.get("user_agent", "godsent-omezurike-toolkit"),
        )
        rows = username_results_to_rows(results)
        output = render(rows, fmt=fmt, title=f"osint username — {username}")
        if output:
            click.echo(output)

    @osint_group.command("email")
    @click.argument("address")
    @click.pass_context
    def email_cmd(ctx, address):
        """Check an email address's format and whether it's a known disposable domain."""
        cfg = ctx.obj["config"]
        osint_cfg = get_section(cfg, "osint")
        fmt = get_section(cfg, "general").get("output_format", "table")

        log.debug("Checking email: %s", address)
        findings = check_email(address, osint_cfg.get("disposable_email_domains", []))
        result = AnalysisResult(subject=address, findings=findings)

        output = render(result.to_rows(), fmt=fmt, title=f"osint email — {address}")
        if output:
            click.echo(output)

    @osint_group.command("phone")
    @click.argument("number")
    @click.option("--region", default=None,
                  help="Default region (e.g. NG, US) to assume if the number has no country code.")
    @click.pass_context
    def phone_cmd(ctx, number, region):
        """Validate a phone number offline and report region/line-type metadata."""
        cfg = ctx.obj["config"]
        fmt = get_section(cfg, "general").get("output_format", "table")

        log.debug("Checking phone: %s (region=%s)", number, region)
        findings = check_phone(number, default_region=region)
        result = AnalysisResult(subject=number, findings=findings)

        output = render(result.to_rows(), fmt=fmt, title=f"osint phone — {number}")
        if output:
            click.echo(output)
