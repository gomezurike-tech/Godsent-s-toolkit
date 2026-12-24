"""
sysinfo: a small built-in module that exists mainly to prove the plugin
pattern works end-to-end before phishing.py / osint.py / vuln_explainer.py
get dropped into this folder. Also genuinely useful: quick environment info.
"""

import platform
import sys

import click

from godsent_toolkit import __version__
from godsent_toolkit.config import get_section
from godsent_toolkit.logger import get_logger
from godsent_toolkit.output import render

log = get_logger("sysinfo")


def register(cli_group):
    @cli_group.command("sysinfo")
    @click.pass_context
    def sysinfo(ctx):
        """Show toolkit version and basic environment info."""
        cfg = ctx.obj["config"]
        fmt = get_section(cfg, "general").get("output_format", "table")

        log.debug("Gathering system info")
        rows = [
            {
                "toolkit_version": __version__,
                "python_version": sys.version.split()[0],
                "platform": platform.platform(),
                "output_format": fmt,
            }
        ]
        result = render(rows, fmt=fmt, title="Godsent Omezurike Toolkit — sysinfo")
        if result:
            click.echo(result)
