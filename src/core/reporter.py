# IRIS - Threat Intelligence Correlator & Alert Engine
"""Report generation — JSON, CSV, and rich table output."""

import csv
import json
import logging
from io import StringIO
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich import box

logger = logging.getLogger(__name__)
console = Console()


def _avg_confidence(results: list[dict]) -> float:
    vals = [r.get("confidence", 0) for r in results if r.get("confidence") is not None]
    return round(sum(vals) / len(vals), 1) if vals else 0.0


def _risk_label(confidence: float) -> str:
    if confidence >= 75:
        return "[bold red]HIGH RISK[/bold red]"
    if confidence >= 40:
        return "[bold yellow]MEDIUM RISK[/bold yellow]"
    if confidence > 0:
        return "[bold cyan]LOW RISK[/bold cyan]"
    return "[dim]CLEAN[/dim]"


def print_scan_results(indicator: str, results: list[dict], correlations: list[dict] = None) -> None:
    """Print a rich formatted scan result table to the terminal.

    Args:
        indicator: The scanned indicator value.
        results: List of feed result dicts.
        correlations: Optional list of correlation dicts.
    """
    avg = _avg_confidence(results)
    risk = _risk_label(avg)

    console.print()
    console.print(f"[bold cyan]╔══ IRIS SCAN RESULT ══╗[/bold cyan]")
    console.print(f"[bold white]  Target:[/bold white] {indicator}")
    console.print(f"[bold white]  Risk:[/bold white]   {risk}  [dim](avg confidence: {avg}%)[/dim]")
    console.print()

    table = Table(box=box.ROUNDED, show_header=True, header_style="bold cyan")
    table.add_column("Feed", style="white", min_width=14)
    table.add_column("Malicious", justify="center")
    table.add_column("Confidence", justify="right")
    table.add_column("Tags", style="dim")

    for r in results:
        mal = "[red]YES[/red]" if r.get("malicious") else "[green]NO[/green]"
        conf = f"{r.get('confidence', 0):.1f}%"
        tags = ", ".join(r.get("tags", [])[:5]) or "—"
        table.add_row(r.get("feed", ""), mal, conf, tags)

    console.print(table)

    if correlations:
        console.print()
        console.print(f"[bold yellow]⚡ Correlations Found: {len(correlations)}[/bold yellow]")
        for c in correlations:
            console.print(f"  [dim]{c['indicator1']} ↔ {c['indicator2']}[/dim]  [{c['type']}]  strength: {c['strength']:.0%}")

    console.print()


def to_json(indicator: str, results: list[dict], correlations: list[dict] = None) -> str:
    """Serialize results to a JSON string.

    Args:
        indicator: The scanned indicator.
        results: Feed results.
        correlations: Correlation results.

    Returns:
        JSON string.
    """
    return json.dumps({
        "indicator": indicator,
        "confidence": _avg_confidence(results),
        "results": results,
        "correlations": correlations or []
    }, indent=2, default=str)


def to_csv(results: list[dict]) -> str:
    """Serialize results to a CSV string.

    Args:
        results: Feed results list.

    Returns:
        CSV string.
    """
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=["feed", "indicator", "malicious", "confidence", "tags"])
    writer.writeheader()
    for r in results:
        writer.writerow({
            "feed": r.get("feed", ""),
            "indicator": r.get("indicator", ""),
            "malicious": r.get("malicious", False),
            "confidence": r.get("confidence", 0),
            "tags": "|".join(r.get("tags", []))
        })
    return output.getvalue()
