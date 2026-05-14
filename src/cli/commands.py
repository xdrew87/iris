# IRIS - Threat Intelligence Correlator & Alert Engine
"""Click CLI — all user-facing commands."""

import asyncio
import json
import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel

from core.config import load_config
from core.database import init_db, get_db, WatchTarget
from core.aggregator import Aggregator
from core.correlator import Correlator
from core.monitor import Monitor
from core.reporter import print_scan_results, to_json, to_csv

console = Console()
logger = logging.getLogger(__name__)

BANNER = """
[bold cyan]
  ██╗██████╗ ██╗███████╗
  ██║██╔══██╗██║██╔════╝
  ██║██████╔╝██║███████╗
  ██║██╔══██╗██║╚════██║
  ██║██║  ██║██║███████║
  ╚═╝╚═╝  ╚═╝╚═╝╚══════╝
[/bold cyan]
[dim]  Threat Intelligence Correlator & Alert Engine[/dim]
[dim]  github.com/xdrew87/iris[/dim]
"""


def _detect_type(indicator: str) -> str:
    """Auto-detect indicator type from its format."""
    import re
    # MD5/SHA1/SHA256 hash
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", indicator):
        return "hash"
    # IPv4
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", indicator):
        return "ip"
    # URL
    if indicator.startswith("http://") or indicator.startswith("https://"):
        return "url"
    return "domain"


@click.group()
@click.option("--config", default="config.yaml", show_default=True, help="Path to config file.")
@click.option("--debug", is_flag=True, help="Enable debug logging.")
@click.pass_context
def cli(ctx: click.Context, config: str, debug: bool) -> None:
    """IRIS — Threat Intelligence Correlator & Alert Engine."""
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    ctx.ensure_object(dict)
    cfg = load_config(Path(config))
    init_db(cfg)
    ctx.obj["config"] = cfg


@cli.command()
@click.pass_context
def init(ctx: click.Context) -> None:
    """Initialize IRIS workspace and validate configuration."""
    console.print(BANNER)
    cfg = ctx.obj["config"]
    feeds_cfg = cfg.get("feeds", {})

    console.print(Panel("[bold green]IRIS Initialized[/bold green]", expand=False))
    console.print("\n[bold]Feed Status:[/bold]")
    for feed_name, feed_cfg in feeds_cfg.items():
        enabled = feed_cfg.get("enabled", True)
        has_key = bool(feed_cfg.get("api_key") or feed_cfg.get("api_id"))
        status = "[green]✓ Enabled[/green]" if enabled else "[dim]✗ Disabled[/dim]"
        key_status = "[green]Key set[/green]" if has_key else "[yellow]No key (optional feeds may still work)[/yellow]"
        console.print(f"  {feed_name:<15} {status}   {key_status}")


@cli.command()
@click.argument("indicator")
@click.option("--type", "indicator_type", default=None, help="Force indicator type: ip, domain, hash, url")
@click.option("--output", default=None, help="Save results to file.")
@click.option("--format", "fmt", default="table", type=click.Choice(["table", "json", "csv"]), show_default=True)
@click.pass_context
def scan(ctx: click.Context, indicator: str, indicator_type: str, output: str, fmt: str) -> None:
    """Scan a single indicator across all enabled feeds."""
    console.print(BANNER)
    cfg = ctx.obj["config"]
    ind_type = indicator_type or _detect_type(indicator)

    console.print(f"[cyan]Scanning:[/cyan] {indicator}  [dim]({ind_type})[/dim]\n")

    async def _run():
        agg = Aggregator(cfg)
        corr = Correlator(cfg)
        results = await agg.scan(indicator, ind_type)
        correlations = corr.correlate(results)
        await agg.close()
        return results, correlations

    results, correlations = asyncio.run(_run())

    if not results:
        console.print("[yellow]No results returned from any feed.[/yellow]")
        return

    if fmt == "table":
        print_scan_results(indicator, results, correlations)
    elif fmt == "json":
        out = to_json(indicator, results, correlations)
        console.print(out)
        if output:
            Path(output).write_text(out)
    elif fmt == "csv":
        out = to_csv(results)
        console.print(out)
        if output:
            Path(output).write_text(out)


@cli.command()
@click.argument("indicator", required=False)
@click.option("--scope", default=None, help="Path to JSON scope file with multiple targets.")
@click.pass_context
def watch(ctx: click.Context, indicator: str, scope: str) -> None:
    """Add target(s) to continuous monitoring, then start the watch loop."""
    console.print(BANNER)
    cfg = ctx.obj["config"]
    db = get_db()

    targets_to_add = []
    if indicator:
        targets_to_add.append({"value": indicator, "type": _detect_type(indicator), "label": ""})
    if scope:
        scope_data = json.loads(Path(scope).read_text())
        targets_to_add.extend(scope_data.get("targets", []))

    for t in targets_to_add:
        existing = db.query(WatchTarget).filter_by(value=t["value"]).first()
        if not existing:
            wt = WatchTarget(value=t["value"], type=t["type"], label=t.get("label", ""))
            db.add(wt)
            console.print(f"[green]+ Watching:[/green] {t['value']}")
        else:
            console.print(f"[dim]Already watching: {t['value']}[/dim]")
    db.commit()
    db.close()

    monitor = Monitor(cfg)
    console.print(f"\n[cyan]Monitor starting — interval: {monitor.interval}s[/cyan]")
    console.print("[dim]Press Ctrl+C to stop.[/dim]\n")
    try:
        asyncio.run(monitor.run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitor stopped.[/yellow]")


@cli.command()
@click.option("--scope", required=True, help="Path to JSON scope file.")
@click.option("--output", default=None, help="Output file path.")
@click.option("--format", "fmt", default="table", type=click.Choice(["table", "json", "csv"]))
@click.pass_context
def correlate(ctx: click.Context, scope: str, output: str, fmt: str) -> None:
    """Run correlation analysis across all targets in a scope file."""
    console.print(BANNER)
    cfg = ctx.obj["config"]
    scope_data = json.loads(Path(scope).read_text())
    targets = scope_data.get("targets", [])

    if not targets:
        console.print("[red]No targets found in scope file.[/red]")
        return

    console.print(f"[cyan]Correlating {len(targets)} targets...[/cyan]\n")

    async def _run():
        agg = Aggregator(cfg)
        all_results = []
        for t in targets:
            indicator = t["value"]
            ind_type = t.get("type") or _detect_type(indicator)
            results = await agg.scan(indicator, ind_type)
            all_results.extend(results)
        await agg.close()
        return all_results

    all_results = asyncio.run(_run())
    corr = Correlator(cfg)
    correlations = corr.correlate(all_results)

    if fmt == "table":
        for t in targets:
            ind = t["value"]
            ind_results = [r for r in all_results if r.get("indicator") == ind]
            print_scan_results(ind, ind_results, [c for c in correlations if ind in (c["indicator1"], c["indicator2"])])
    elif fmt == "json":
        out = json.dumps({"results": all_results, "correlations": correlations}, indent=2, default=str)
        console.print(out)
        if output:
            Path(output).write_text(out)


@cli.command()
@click.option("--port", default=8080, show_default=True, help="Dashboard port.")
@click.pass_context
def dashboard(ctx: click.Context, port: int) -> None:
    """Launch the IRIS web dashboard."""
    try:
        import subprocess
        import sys
        console.print(f"[cyan]Starting IRIS dashboard on http://localhost:{port}[/cyan]")
        subprocess.run([sys.executable, "dashboard/backend/app.py", "--port", str(port)])
    except FileNotFoundError:
        console.print("[red]Dashboard backend not found. Ensure dashboard/backend/app.py exists.[/red]")


@cli.command()
@click.option("--format", "fmt", default="table", type=click.Choice(["table", "json", "csv"]))
@click.option("--output", default=None, help="Output file path.")
@click.pass_context
def report(ctx: click.Context, fmt: str, output: str) -> None:
    """Generate a report from all stored scan results."""
    from core.database import ScanResult
    db = get_db()
    scan_results = db.query(ScanResult).order_by(ScanResult.scanned_at.desc()).limit(500).all()
    db.close()

    if not scan_results:
        console.print("[yellow]No scan results in database.[/yellow]")
        return

    rows = [{"feed": r.feed_name, "indicator": "", "scanned_at": str(r.scanned_at), **r.get_result()} for r in scan_results]

    if fmt == "json":
        out = json.dumps(rows, indent=2, default=str)
    elif fmt == "csv":
        out = to_csv(rows)
    else:
        for r in rows[:50]:
            console.print(f"[cyan]{r.get('feed','?')}[/cyan]  {r.get('indicator','?')}  conf: {r.get('confidence', 0)}")
        return

    if output:
        Path(output).write_text(out)
        console.print(f"[green]Report saved to {output}[/green]")
    else:
        console.print(out)
