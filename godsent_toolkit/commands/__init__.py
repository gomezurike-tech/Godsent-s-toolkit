"""
Each module in this package (phishing.py, osint.py, vuln_explainer.py, ...)
exposes a `register(cli_group)` function that attaches its own click
command/group onto the root CLI. cli.py discovers and calls these
automatically, so adding module #2 later means: drop in a file here,
nothing in cli.py changes.
"""

import importlib
import pkgutil
from pathlib import Path

COMMANDS_PACKAGE = "godsent_toolkit.commands"

# Populated by discover_and_register(); read by the `doctor` command.
# Simple module-level cache beats threading state through click's
# context before the group has even finished building itself.
LOADED_MODULES: list[str] = []


def discover_and_register(cli_group) -> list[str]:
    """
    Import every module in this package and call its register(cli_group)
    if it defines one. Returns the names of modules that registered
    successfully, so the CLI can report what's loaded (e.g. in `got doctor`).
    """
    global LOADED_MODULES
    registered = []
    package_dir = Path(__file__).parent

    for _, module_name, _ in pkgutil.iter_modules([str(package_dir)]):
        if module_name.startswith("_"):
            continue
        module = importlib.import_module(f"{COMMANDS_PACKAGE}.{module_name}")
        if hasattr(module, "register"):
            module.register(cli_group)
            registered.append(module_name)

    LOADED_MODULES = registered
    return registered
