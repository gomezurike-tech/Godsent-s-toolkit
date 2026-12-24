"""
Godsent Omezurike Toolkit (GOT) — root CLI.

Usage:
    got --help
    got sysinfo
    got --format json sysinfo
    got doctor

Every future module (phishing checker, OSINT lookup, vuln explainer)
registers itself as a subcommand automatically — see commands/__init__.py.
"""

import click

from godsent_toolkit import __version__
from godsent_toolkit import commands as commands_pkg
from godsent_toolkit.commands import discover_and_register
from godsent_toolkit.config import load_config
from godsent_toolkit.logger import setup_logging


@click.group()
@click.version_option(__version__, prog_name="Godsent Omezurike Toolkit")
@click.option("--verbose", "-v", is_flag=True, help="Show debug-level output.")
@click.option("--quiet", "-q", is_flag=True, help="Only show warnings/errors.")
@click.option(
    "--format", "output_format",
    type=click.Choice(["table", "json", "csv"]),
    default=None,
    help="Override the configured output format for this run.",
)
@click.option("--config", "config_path", default=None, help="Path to a config YAML file.")
@click.pass_context
def cli(ctx, verbose, quiet, output_format, config_path):
    """Godsent Omezurike Toolkit — a modular security toolkit."""
    verbosity = "verbose" if verbose else ("quiet" if quiet else "normal")
    logger = setup_logging(verbosity)

    cfg = load_config(config_path)
    if output_format:
        cfg["general"]["output_format"] = output_format

    ctx.ensure_object(dict)
    ctx.obj["config"] = cfg
    ctx.obj["logger"] = logger


@cli.command("doctor")
def doctor():
    """Report which modules are loaded and basic environment sanity checks."""
    cfg = click.get_current_context().obj["config"]
    click.echo("Godsent Omezurike Toolkit — doctor")
    click.echo(f"Version: {__version__}")
    click.echo(f"Config output_format: {cfg['general']['output_format']}")
    loaded = commands_pkg.LOADED_MODULES
    click.echo(f"Loaded modules: {', '.join(loaded) if loaded else '(none found)'}")


# Discover and attach command modules (sysinfo.py now; phishing.py,
# osint.py, vuln_explainer.py later) at import time, so both `python -m`
# and the installed `got` entry point see the same set of commands.
discover_and_register(cli)


def main():
    cli()


if __name__ == "__main__":
    main()
