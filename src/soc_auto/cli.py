"""Rich CLI and Live TUI for AegisSOC."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
from pathlib import Path
import time
from typing import Sequence

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree
import uvicorn
from starlette.middleware.trustedhost import TrustedHostMiddleware

from soc_auto import __version__
from soc_auto.api.app import create_app
from soc_auto.api.workspace import create_workspace_app
from soc_auto.collector import LogTail
from soc_auto.config import SOCConfig
from soc_auto.demo import generate_demo_logs
from soc_auto.detection.rules import load_rules
from soc_auto.pipeline import PipelineSummary, SOCPipeline
from soc_auto.playbooks.engine import load_playbooks

console = Console()

_SEV_STYLE = {
    "critical": "bold red",
    "high": "bold orange1",
    "medium": "bold yellow",
    "low": "bold cyan",
    "info": "dim",
}


def _render_summary(pipeline: SOCPipeline, summary: PipelineSummary) -> None:
    stats = pipeline.db.get_stats()
    header = (
        f"[bold cyan]Events Ingested:[/] {summary.events_ingested}   "
        f"[bold red]Alerts Triggered:[/] {summary.alerts_triggered}   "
        f"[bold magenta]Playbook Runs:[/] {summary.playbook_runs}   "
        f"[bold green]Blocked IOCs:[/] {stats['blocked_iocs']}"
    )
    console.print(Panel(header, title="AegisSOC Pipeline Summary", border_style="cyan"))

    if summary.alerts:
        table = Table(title="Triggered Security Alerts", show_lines=False)
        table.add_column("Alert ID", style="cyan", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Risk", justify="right")
        table.add_column("Rule")
        table.add_column("Title")
        table.add_column("Source IP")
        table.add_column("MITRE")
        table.add_column("Incident")

        for a in summary.alerts:
            sev_val = a.severity.value
            table.add_row(
                a.alert_id,
                f"[{_SEV_STYLE.get(sev_val, 'white')}]{sev_val.upper()}[/]",
                str(a.risk_score),
                a.rule_id,
                a.title,
                a.src_ip or "-",
                f"{a.mitre_tactic} ({a.mitre_technique})" if a.mitre_tactic else "-",
                a.incident_id or "-",
            )
        console.print(table)

    if summary.runs:
        tree = Tree("[bold magenta]SOAR Playbook Executions[/]")
        for run in summary.runs:
            mode = "DRY-RUN" if run.dry_run else "LIVE"
            node = tree.add(
                f"[bold]{run.playbook_name}[/] ([cyan]{run.run_id}[/]) on [yellow]{run.alert_id}[/] [{mode}]"
            )
            for st in run.steps:
                color = {
                    "executed": "green",
                    "dry_run": "yellow",
                    "skipped": "dim",
                    "failed": "red",
                }.get(st.status, "white")
                node.add(f"[{color}]{st.status.upper()}[/] {st.step_name} ({st.action}): {st.message}")
        console.print(tree)


def _cmd_demo(args: argparse.Namespace, config: SOCConfig) -> int:
    dry_run = True
    pipeline = SOCPipeline(config)
    try:
        raw_logs = generate_demo_logs()
        summary = asyncio.run(pipeline.process_text(raw_logs, enrich=True, run_playbooks=True, dry_run=dry_run))
        if args.json:
            console.print_json(json.dumps(summary.to_dict()))
        else:
            _render_summary(pipeline, summary)
        if args.report:
            out = pipeline.export_markdown_report(Path(args.report))
            console.print(f"[green]Report exported:[/] {out}")
        return 0
    finally:
        pipeline.close()


def _cmd_scan(args: argparse.Namespace, config: SOCConfig) -> int:
    target = Path(args.path)
    dry_run = False if args.execute else config.dry_run
    pipeline = SOCPipeline(config)
    try:
        summary = asyncio.run(
            pipeline.process_path(
                target,
                enrich=not args.no_enrich,
                run_playbooks=not args.no_playbooks,
                dry_run=dry_run,
            )
        )
        if args.json:
            console.print_json(json.dumps(summary.to_dict()))
        else:
            _render_summary(pipeline, summary)
        if args.report:
            out = pipeline.export_markdown_report(Path(args.report))
            console.print(f"[green]Report exported:[/] {out}")
        return 0
    finally:
        pipeline.close()


def _build_watch_panel(pipeline: SOCPipeline, path: Path, lines_seen: int) -> Panel:
    stats = pipeline.db.get_stats()
    table = Table(expand=True, show_lines=False)
    table.add_column("Severity", width=10)
    table.add_column("Risk", width=5, justify="right")
    table.add_column("Title")
    table.add_column("Source IP", width=16)
    table.add_column("Count", width=6, justify="right")
    for a in pipeline.db.list_alerts(limit=10):
        sev = a["severity"]
        table.add_row(
            f"[{_SEV_STYLE.get(sev, 'white')}]{sev.upper()}[/]",
            str(a["risk_score"]),
            a["title"],
            a["src_ip"] or "-",
            str(a["event_count"]),
        )
    subtitle = (
        f"File: {path} | Lines: {lines_seen} | Events: {stats['total_events']} | "
        f"Alerts: {stats['total_alerts']} | Open Cases: {stats['open_incidents']}"
    )
    return Panel(table, title="AegisSOC Live Monitor (Ctrl+C to stop)", subtitle=subtitle, border_style="cyan")


def _cmd_watch(args: argparse.Namespace, config: SOCConfig) -> int:
    target = Path(args.path)
    if not target.is_file():
        console.print(f"[red]Watch target must be an existing file:[/] {target}")
        return 1

    dry_run = False if args.execute else config.dry_run
    pipeline = SOCPipeline(config)
    lines_seen = 0
    tail = LogTail(target, from_start=args.from_start)
    try:
        with Live(_build_watch_panel(pipeline, target, lines_seen), console=console, refresh_per_second=2) as live:
            while True:
                chunk = tail.read()
                if chunk:
                    lines_seen += chunk.count("\n")
                    asyncio.run(pipeline.process_text(chunk, dry_run=dry_run))
                    live.update(_build_watch_panel(pipeline, target, lines_seen))
                time.sleep(args.interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped live watch.[/]")
        return 0
    finally:
        tail.close()
        pipeline.close()


def _cmd_enrich(args: argparse.Namespace, config: SOCConfig) -> int:
    pipeline = SOCPipeline(config)
    try:
        res = asyncio.run(pipeline.enrichment.enrich_ioc(args.ioc, ioc_type=args.type))
        if args.json:
            console.print_json(json.dumps(res.to_dict()))
        else:
            color = "red" if res.reputation == "malicious" else ("yellow" if res.reputation == "suspicious" else "green")
            console.print(
                Panel(
                    f"[bold]IOC:[/] {res.ioc} ({res.ioc_type})\n"
                    f"[bold]Reputation:[/] [{color}]{res.reputation.upper()}[/] (Risk: {res.risk_score}/100)\n"
                    f"[bold]Sources:[/] {', '.join(res.sources)}\n"
                    f"[bold]Tags:[/] {', '.join(res.tags) or '-'}\n"
                    f"[bold]Summary:[/] {res.summary}",
                    title="Threat Intelligence Enrichment",
                    border_style=color,
                )
            )
        return 0
    finally:
        pipeline.close()


def _cmd_incidents(args: argparse.Namespace, config: SOCConfig) -> int:
    pipeline = SOCPipeline(config)
    try:
        if args.inc_action == "list":
            incs = pipeline.db.list_incidents(status=args.status)
            table = Table(title="SOC Incident Cases")
            table.add_column("Incident ID", style="cyan")
            table.add_column("Severity")
            table.add_column("Status")
            table.add_column("Risk", justify="right")
            table.add_column("Assignee")
            table.add_column("Title")
            for inc in incs:
                sev = inc["severity"]
                table.add_row(
                    inc["incident_id"],
                    f"[{_SEV_STYLE.get(sev, 'white')}]{sev.upper()}[/]",
                    inc["status"],
                    str(inc["risk_score"]),
                    inc["assignee"],
                    inc["title"],
                )
            console.print(table)
            return 0

        if args.inc_action == "show":
            inc = pipeline.db.get_incident(args.incident_id)
            if not inc:
                console.print(f"[red]Incident not found:[/] {args.incident_id}")
                return 1
            console.print_json(json.dumps(inc))
            return 0

        if args.inc_action == "update":
            updated = pipeline.db.update_incident(
                args.incident_id,
                status=args.status,
                assignee=args.assignee,
                note=args.note,
            )
            if not updated:
                console.print(f"[red]Incident not found:[/] {args.incident_id}")
                return 1
            console.print(f"[green]Updated {args.incident_id}:[/] status={updated['status']} assignee={updated['assignee']}")
            return 0

        if args.inc_action == "export":
            out = pipeline.export_markdown_report(Path(args.output))
            console.print(f"[green]Exported report to[/] {out}")
            return 0

        return 1
    finally:
        pipeline.close()


def _cmd_rules(args: argparse.Namespace, config: SOCConfig) -> int:
    try:
        rules = load_rules(config.rules_dir)
    except ValueError as exc:
        console.print(f"[red]Rule validation error:[/] {exc}")
        return 1

    if args.rules_action == "validate":
        console.print(f"[green]Validated {len(rules)} detection rule(s) in {config.rules_dir}.[/]")
        return 0

    table = Table(title=f"Detection Rules ({len(rules)})")
    table.add_column("ID", style="cyan")
    table.add_column("Severity")
    table.add_column("Type")
    table.add_column("MITRE")
    table.add_column("Title")
    for r in rules:
        sev = r.severity.value
        corr = r.correlation.get("type") if r.correlation else "signature"
        table.add_row(
            r.rule_id,
            f"[{_SEV_STYLE.get(sev, 'white')}]{sev.upper()}[/]",
            corr,
            f"{r.mitre_tactic} ({r.mitre_technique})".strip(),
            r.title,
        )
    console.print(table)
    return 0


def _cmd_playbooks(args: argparse.Namespace, config: SOCConfig) -> int:
    try:
        pbs = load_playbooks(config.playbooks_dir)
    except ValueError as exc:
        console.print(f"[red]Playbook validation error:[/] {exc}")
        return 1

    if args.pb_action == "list":
        table = Table(title=f"SOAR Playbooks ({len(pbs)})")
        table.add_column("ID", style="cyan")
        table.add_column("Name")
        table.add_column("Steps")
        for pb in pbs:
            steps = " -> ".join(s.action for s in pb.steps)
            table.add_row(pb.playbook_id, pb.name, steps)
        console.print(table)
        return 0

    if args.pb_action == "run":
        pipeline = SOCPipeline(config)
        try:
            pb = next((p for p in pipeline.playbooks if p.playbook_id == args.playbook_id), None)
            if not pb:
                console.print(f"[red]Playbook not found:[/] {args.playbook_id}")
                return 1
            alert_dict = pipeline.db.get_alert(args.alert_id)
            if not alert_dict:
                console.print(f"[red]Alert not found:[/] {args.alert_id}")
                return 1
            from soc_auto.models import Alert, Severity

            alert_obj = Alert(
                alert_id=alert_dict["alert_id"],
                rule_id=alert_dict["rule_id"],
                title=alert_dict["title"],
                description=alert_dict["description"],
                severity=Severity.from_str(alert_dict["severity"]),
                risk_score=alert_dict["risk_score"],
                mitre_tactic=alert_dict["mitre_tactic"],
                mitre_technique=alert_dict["mitre_technique"],
                src_ip=alert_dict["src_ip"],
                dst_ip=alert_dict["dst_ip"],
                user=alert_dict["user"],
                hostname=alert_dict["hostname"],
                event_count=alert_dict["event_count"],
                fingerprint=alert_dict["fingerprint"],
                first_seen=alert_dict["first_seen"],
                last_seen=alert_dict["last_seen"],
                iocs=alert_dict["iocs"],
                enrichments=alert_dict["enrichments"],
                sample_events=alert_dict["sample_events"],
                tags=alert_dict["tags"],
                incident_id=alert_dict["incident_id"],
            )
            run = asyncio.run(
                pipeline.playbook_engine.run_playbook(
                    pb, alert_obj, dry_run=False if args.execute else config.dry_run
                )
            )
            console.print_json(json.dumps(run.to_dict()))
            return 0
        finally:
            pipeline.close()

    return 1


def _tailscale_ipv4(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError("Enter the host's Tailscale IPv4 address") from exc
    if address not in ipaddress.IPv4Network("100.64.0.0/10"):
        raise argparse.ArgumentTypeError("Use a Tailscale IPv4 address in 100.64.0.0/10")
    return str(address)


def _cmd_serve(args: argparse.Namespace, config: SOCConfig) -> int:
    tailscale_ip = args.android_tailscale_ip
    # Tailscale for Android forwards incoming TCP connections to IPv4 loopback.
    host = "127.0.0.1" if tailscale_ip else (args.host or config.api_host)
    port = args.port or config.api_port
    token_required = args.require_token or tailscale_ip or host not in {"localhost", "127.0.0.1", "::1"}
    if token_required and not config.api_token.strip():
        console.print("[red]Set SOC_API_TOKEN before enabling remote access.[/]")
        return 1
    paths = (*config.watch_paths, *(Path(path) for path in args.watch))
    config.watch_paths = tuple(dict.fromkeys(path.absolute() for path in paths))
    config.watch_from_start = config.watch_from_start or args.from_start
    url_host = f"[{host}]" if ":" in host else host
    vpn_url = f"Tailscale URL: http://{tailscale_ip}:{port}/\n" if tailscale_ip else ""
    console.print(
        Panel(
            f"[bold green]AegisSOC Dashboard & API starting[/]\n"
            f"Dashboard: [cyan]http://{url_host}:{port}/[/]\n"
            f"{vpn_url}"
            f"Swagger Docs: [cyan]http://{url_host}:{port}/docs[/]\n"
            f"Mode: [yellow]{'Dry-Run Safe Mode' if config.dry_run else 'Live Playbooks'}[/]",
            border_style="green",
        )
    )
    app = create_app(config)
    if tailscale_ip:
        app.add_middleware(
            TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", tailscale_ip]
        )
    uvicorn.run(app, host=host, port=port, log_level=config.log_level.lower())
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--offline",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable external Threat Intel HTTP requests",
    )

    parser = argparse.ArgumentParser(
        prog="soc-auto",
        parents=[common],
        description="AegisSOC — Unified SOC Automation Platform (SIEM + Threat Intel + SOAR + Dashboard)",
    )
    parser.add_argument("--version", action="version", version=f"soc-auto {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # demo
    p_demo = sub.add_parser("demo", parents=[common], help="Run realistic multi-stage attack simulation end-to-end")
    p_demo.add_argument("--execute", action="store_true", help=argparse.SUPPRESS)
    p_demo.add_argument("--report", help="Export Markdown incident report to path")
    p_demo.add_argument("--json", action="store_true", help="Output JSON summary")

    # scan
    p_scan = sub.add_parser("scan", parents=[common], help="Ingest and analyze a log file or directory")
    p_scan.add_argument("path", help="Path to log file or directory")
    p_scan.add_argument("--no-enrich", action="store_true", help="Skip Threat Intel enrichment")
    p_scan.add_argument("--no-playbooks", action="store_true", help="Skip SOAR playbook execution")
    p_scan.add_argument("--execute", action="store_true", help="Execute containment actions live (disable dry-run)")
    p_scan.add_argument("--report", help="Export Markdown report to path")
    p_scan.add_argument("--json", action="store_true", help="Output JSON summary")

    # watch
    p_watch = sub.add_parser("watch", parents=[common], help="Stream and monitor a log file in real time with Rich Live TUI")
    p_watch.add_argument("path", help="Log file to tail")
    p_watch.add_argument("--from-start", action="store_true", help="Process existing file lines before tailing")
    p_watch.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds")
    p_watch.add_argument("--execute", action="store_true", help="Execute containment actions live")

    # enrich
    p_enrich = sub.add_parser("enrich", parents=[common], help="Enrich an IP, domain, URL, or file hash")
    p_enrich.add_argument("ioc", help="Indicator of Compromise to enrich")
    p_enrich.add_argument("--type", help="Explicit IOC type (ip, domain, url, md5, sha1, sha256)")
    p_enrich.add_argument("--json", action="store_true", help="Output JSON")

    # incidents
    p_inc = sub.add_parser("incidents", help="Manage SOC incident cases")
    inc_sub = p_inc.add_subparsers(dest="inc_action", required=True)
    p_inc_list = inc_sub.add_parser("list", help="List incidents")
    p_inc_list.add_argument("--status", help="Filter by status")
    p_inc_show = inc_sub.add_parser("show", help="Show incident details")
    p_inc_show.add_argument("incident_id")
    p_inc_upd = inc_sub.add_parser("update", help="Update incident status, assignee, or note")
    p_inc_upd.add_argument("incident_id")
    p_inc_upd.add_argument("--status", choices=["open", "investigating", "contained", "resolved", "false_positive"])
    p_inc_upd.add_argument("--assignee")
    p_inc_upd.add_argument("--note")
    p_inc_exp = inc_sub.add_parser("export", help="Export Markdown SOC report")
    p_inc_exp.add_argument("--output", default="reports/soc_report.md")

    # rules
    p_rules = sub.add_parser("rules", help="List or validate YAML detection rules")
    rules_sub = p_rules.add_subparsers(dest="rules_action", required=True)
    rules_sub.add_parser("list", help="List loaded rules")
    rules_sub.add_parser("validate", help="Validate YAML syntax and schema")

    # playbooks
    p_pb = sub.add_parser("playbooks", help="List or manually run SOAR playbooks")
    pb_sub = p_pb.add_subparsers(dest="pb_action", required=True)
    pb_sub.add_parser("list", help="List playbooks")
    p_pb_run = pb_sub.add_parser("run", help="Run a playbook on an alert")
    p_pb_run.add_argument("playbook_id")
    p_pb_run.add_argument("--alert-id", required=True)
    p_pb_run.add_argument("--execute", action="store_true")

    # serve
    p_serve = sub.add_parser("serve", help="Start FastAPI-style ASGI Web Dashboard and REST API")
    bind_group = p_serve.add_mutually_exclusive_group()
    bind_group.add_argument("--host", help="Bind host (default 127.0.0.1)")
    bind_group.add_argument(
        "--android-tailscale-ip",
        type=_tailscale_ipv4,
        help="Enable token-protected access through the Android Tailscale app",
    )
    p_serve.add_argument("--port", type=int, help="Bind port (default 8080)")
    p_serve.add_argument("--require-token", action="store_true", help="Require SOC_API_TOKEN for proxied access")
    p_serve.add_argument("--watch", action="append", default=[], help="Tail a log file (repeatable)")
    p_serve.add_argument("--from-start", action="store_true", help="Read existing lines in watched files")

    p_portfolio = sub.add_parser("portfolio", help="Serve a read-only dashboard with synthetic SOC data")
    p_portfolio.add_argument("--port", type=int, default=8080, help="Local port for the demo server")

    p_workspace = sub.add_parser("workspace", help="Serve isolated guest workspaces for user-submitted logs")
    p_workspace.add_argument("--port", type=int, default=8080, help="Local port for the workspace server")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in {"portfolio", "workspace"}:
        if not 1 <= args.port <= 65535:
            parser.error("--port must be between 1 and 65535")
        app = create_workspace_app() if args.command == "workspace" else create_app(portfolio_demo=True)
        uvicorn.run(app, host="127.0.0.1", port=args.port, limit_concurrency=64)
        return 0
    try:
        config = SOCConfig.from_env()
    except ValueError as exc:
        parser.error(str(exc))
    if getattr(args, "offline", False):
        config.offline_enrich = True

    dispatch = {
        "demo": _cmd_demo,
        "scan": _cmd_scan,
        "watch": _cmd_watch,
        "enrich": _cmd_enrich,
        "incidents": _cmd_incidents,
        "rules": _cmd_rules,
        "playbooks": _cmd_playbooks,
        "serve": _cmd_serve,
    }
    return dispatch[args.command](args, config)


if __name__ == "__main__":
    raise SystemExit(main())
