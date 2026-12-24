"""
vuln-explain: ask an Anthropic model to explain a vulnerability.

    got vuln-explain --cve CVE-2021-44228
    got vuln-explain --snippet-file login.py
    got vuln-explain --description "SQL query built with f-string from user input"

Requires your own ANTHROPIC_API_KEY in the environment — see
`got vuln-explain --help` or the README for how to set it.
"""

from pathlib import Path

import click

from godsent_toolkit.config import get_section
from godsent_toolkit.logger import get_logger
from godsent_toolkit.output import status
from godsent_toolkit.vuln_lib import ExplainerError, explain

log = get_logger("vuln_explainer")


def register(cli_group):
    @cli_group.command("vuln-explain")
    @click.option("--cve", default=None, help="A CVE ID, e.g. CVE-2021-44228.")
    @click.option(
        "--snippet-file", "snippet_file",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        default=None,
        help="Path to a code/config file to explain.",
    )
    @click.option("--description", default=None, help="Free-text description of the issue.")
    @click.pass_context
    def vuln_explain(ctx, cve, snippet_file, description):
        """Explain a vulnerability: by CVE ID, a code snippet, or a free-text description."""
        provided = [v for v in (cve, snippet_file, description) if v]
        if len(provided) == 0:
            raise click.UsageError("Provide one of --cve, --snippet-file, or --description.")
        if len(provided) > 1:
            raise click.UsageError("Provide only one of --cve, --snippet-file, or --description.")

        if cve:
            value = cve
        elif snippet_file:
            value = snippet_file.read_text(encoding="utf-8", errors="replace")
        else:
            value = description

        cfg = ctx.obj["config"]
        vuln_cfg = get_section(cfg, "vuln_explainer")

        log.debug("Explaining input of length %d", len(value))
        try:
            result = explain(value, vuln_cfg)
        except ExplainerError as exc:
            status(str(exc), level="error")
            raise SystemExit(1) from exc

        if result["input_kind"] == "cve_id":
            status(
                "Note: this explains the vulnerability CLASS the model "
                "associates with this ID, not a live/verified CVE database "
                "lookup.", level="warn",
            )
        click.echo()
        click.echo(result["explanation"])
