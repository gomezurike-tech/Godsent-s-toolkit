"""
Shared output rendering so every module produces results that look
and behave the same way: a list of dict rows in -> table / json / csv out.
"""

import csv
import io
import json
from typing import Any

from rich.console import Console
from rich.table import Table

console = Console()


def render(rows: list[dict[str, Any]], fmt: str = "table", title: str = "") -> str:
    """
    rows: list of flat dicts, all with (roughly) the same keys.
    fmt:  'table' prints directly via rich and returns "" (already shown),
          'json' and 'csv' return a string for the caller to print/save.
    """
    if not rows:
        if fmt == "table":
            console.print("[yellow]No results.[/yellow]")
            return ""
        if fmt == "json":
            return "[]"
        if fmt == "csv":
            return ""

    if fmt == "table":
        table = Table(title=title or None, show_lines=False)
        for key in rows[0]:
            table.add_column(str(key))
        for row in rows:
            table.add_row(*[str(v) for v in row.values()])
        console.print(table)
        return ""

    if fmt == "json":
        return json.dumps(rows, indent=2, default=str)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        return buf.getvalue()

    raise ValueError(f"Unknown output format: {fmt}")


def status(message: str, level: str = "info") -> None:
    """Quick colored status line, separate from result tables."""
    colors = {"info": "cyan", "ok": "green", "warn": "yellow", "error": "red"}
    color = colors.get(level, "white")
    console.print(f"[{color}]{message}[/{color}]")
