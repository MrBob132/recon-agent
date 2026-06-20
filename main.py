"""
Security Reviewer Agent — CLI entry point.

Usage:
    python main.py --path /path/to/codebase [--db findings.db] [--model claude-opus-4-8]
"""

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich import box

import db as _db
import agent as _agent

console = Console()

SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "dim",
}

AUTH_LABEL = {1: "[green]yes[/green]", 0: "[red]no[/red]", None: "[dim]?[/dim]"}


def _auth_label(val) -> str:
    return AUTH_LABEL.get(val, "[dim]?[/dim]")


def print_endpoints_table(endpoints):
    t = Table(
        title="Endpoints discovered",
        box=box.SIMPLE_HEAVY,
        show_lines=True,
        highlight=True,
    )
    t.add_column("Method", style="bold cyan", no_wrap=True)
    t.add_column("Route", style="bold white")
    t.add_column("Auth?", no_wrap=True)
    t.add_column("File", style="dim")
    t.add_column("Line", style="dim", justify="right")
    t.add_column("Parameters")

    for ep in endpoints:
        params_raw = ep["parameters"]
        if params_raw:
            try:
                params = json.loads(params_raw)
                param_str = ", ".join(
                    f"{p['name']} ({p.get('in', '?')})" for p in params
                )
            except Exception:
                param_str = params_raw
        else:
            param_str = ""

        t.add_row(
            ep["http_method"] or "",
            ep["route_path"] or "",
            _auth_label(ep["auth_required"]),
            ep["file_path"] or "",
            str(ep["line_number"]) if ep["line_number"] else "",
            param_str,
        )

    console.print(t)


def print_risks_table(risks):
    t = Table(
        title="Security risks",
        box=box.SIMPLE_HEAVY,
        show_lines=True,
        highlight=True,
    )
    t.add_column("Sev", no_wrap=True)
    t.add_column("Category")
    t.add_column("Title")
    t.add_column("Endpoint")
    t.add_column("Description")

    for risk in risks:
        sev = risk["severity"] or "?"
        style = SEVERITY_STYLE.get(sev, "")
        endpoint = f"{risk['http_method']} {risk['route_path']}" if risk["route_path"] else ""
        t.add_row(
            f"[{style}]{sev}[/{style}]" if style else sev,
            risk["category"] or "",
            risk["title"] or "",
            endpoint,
            risk["description"] or "",
        )

    console.print(t)


def main():
    parser = argparse.ArgumentParser(description="AI-powered codebase security scanner")
    parser.add_argument("--path", required=True, help="Path to the codebase to scan")
    parser.add_argument("--db", default="findings.db", help="SQLite output database path")
    parser.add_argument("--model", default="claude-sonnet-4-6", help="Claude model to use")
    args = parser.parse_args()

    codebase = Path(args.path).resolve()
    if not codebase.exists():
        console.print(f"[bold red]Error:[/bold red] path does not exist: {codebase}")
        sys.exit(1)

    console.rule("[bold blue]Security Reviewer Agent[/bold blue]")
    console.print(f"  Target : [cyan]{codebase}[/cyan]")
    console.print(f"  Model  : [cyan]{args.model}[/cyan]")
    console.print(f"  DB     : [cyan]{args.db}[/cyan]")
    console.print()

    conn = _db.connect(args.db)
    scan_id = _db.create_scan(conn, str(codebase), args.model)
    console.print(f"[dim]Scan #{scan_id} started[/dim]")

    def on_tool_call(name: str, inputs: dict):
        if name == "report_endpoint":
            console.print(
                f"  [green]+[/green] endpoint  "
                f"[bold]{inputs.get('http_method', '?')}[/bold] "
                f"[white]{inputs.get('route_path', '?')}[/white]"
            )
        elif name == "report_risk":
            sev = inputs.get("severity", "?")
            style = SEVERITY_STYLE.get(sev, "")
            sev_str = f"[{style}]{sev}[/{style}]" if style else sev
            console.print(
                f"  [yellow]![/yellow] risk      "
                f"{sev_str}  {inputs.get('title', '?')}"
            )
        elif name == "list_files":
            console.print(f"  [dim]→ list_files  {inputs.get('path', '')}[/dim]")
        elif name == "grep_files":
            console.print(f"  [dim]→ grep        {inputs.get('pattern', '')}[/dim]")
        elif name == "read_file":
            console.print(f"  [dim]→ read        {inputs.get('path', '')}[/dim]")
        elif name == "finish":
            console.print("  [bold green]✓ Agent finished[/bold green]")

    try:
        with console.status("[bold green]Scanning…[/bold green]", spinner="dots"):
            summary = _agent.run_scan(
                str(codebase), conn, scan_id, model=args.model, on_tool_call=on_tool_call
            )
        _db.finish_scan(conn, scan_id)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted — partial results saved.[/yellow]")
        _db.fail_scan(conn, scan_id)
        sys.exit(130)
    except Exception as exc:
        console.print(f"\n[bold red]Error:[/bold red] {exc}")
        _db.fail_scan(conn, scan_id)
        raise

    console.print()
    if summary:
        console.print(f"[bold]Summary:[/bold] {summary}")
        console.print()

    endpoints = _db.get_endpoints(conn, scan_id)
    risks = _db.get_risks(conn, scan_id)

    if endpoints:
        print_endpoints_table(endpoints)
    else:
        console.print("[dim]No endpoints found.[/dim]")

    console.print()

    if risks:
        print_risks_table(risks)
    else:
        console.print("[dim]No risks found.[/dim]")

    console.print()
    console.rule()
    console.print(
        f"[bold]Scan #{scan_id} complete.[/bold]  "
        f"{len(endpoints)} endpoint(s), {len(risks)} risk(s).  "
        f"DB: [cyan]{args.db}[/cyan]"
    )


if __name__ == "__main__":
    main()
