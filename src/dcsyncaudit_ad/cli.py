"""
DCSyncAudit-AD - Command Line Interface
==========================================

CLI for DCSyncAudit-AD providing commands for:
- audit: Perform DCSync rights audit
- monitor: Compare current state with baseline
- harden: Generate hardening recommendations
- baseline: Create or manage the approved baseline
- report: Generate reports in various formats

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

from .auditor import DCSyncAuditor
from .monitor import DCSyncMonitor, BaselineManager
from .hardener import DCSyncHardener
from .reporter import DCSyncReporter
from .models import ReportConfig, RiskLevel

console = Console()
logger = logging.getLogger("dcsyncaudit_ad")


def setup_logging(verbose: bool = False, log_file: str = None) -> None:
    """Configure logging for the application."""
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    handlers = [logging.StreamHandler()]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    logging.basicConfig(level=level, format=fmt, handlers=handlers)


def print_banner() -> None:
    """Print the application banner."""
    banner_text = Text()
    banner_text.append("DCSyncAudit-AD", style="bold cyan")
    banner_text.append(" v1.0.0\n", style="cyan")
    banner_text.append("Active Directory DCSync Rights Auditor\n", style="white")
    banner_text.append("Author: Ayi NEDJIMI\n", style="dim")
    banner_text.append("DISCLAIMER: For authorized security auditing only.", style="yellow")
    console.print(Panel(banner_text, border_style="cyan", box=box.DOUBLE))


def create_auditor(args: argparse.Namespace) -> DCSyncAuditor:
    """Create a DCSyncAuditor instance from CLI arguments."""
    additional_legitimate = None
    if hasattr(args, "legitimate_groups") and args.legitimate_groups:
        additional_legitimate = set(args.legitimate_groups.split(","))

    auditor = DCSyncAuditor(
        server=args.server,
        domain=args.domain,
        username=getattr(args, "username", None),
        password=getattr(args, "password", None),
        use_ssl=not getattr(args, "no_ssl", False),
        use_kerberos=getattr(args, "kerberos", False),
        port=getattr(args, "port", None),
        base_dn=getattr(args, "base_dn", None),
        additional_legitimate=additional_legitimate,
        stale_days=getattr(args, "stale_days", 180),
    )
    return auditor


def cmd_audit(args: argparse.Namespace) -> int:
    """Execute the audit command."""
    print_banner()
    console.print("\n[bold]Starting DCSync rights audit...[/bold]\n")

    auditor = create_auditor(args)

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Connecting to LDAP...", total=None)
            auditor.connect()

            progress.update(task, description="Auditing DCSync rights...")
            result = auditor.audit()

            progress.update(task, description="Audit complete!")

        risk_table = Table(title="Risk Score", box=box.ROUNDED)
        risk_table.add_column("Metric", style="cyan")
        risk_table.add_column("Value", style="bold")
        risk_table.add_row("Overall Score", f"{result.risk_score.overall_score:.0f}/100")
        risk_table.add_row("Total Accounts", str(result.risk_score.total_dcsync_accounts))
        risk_table.add_row("Legitimate", str(result.risk_score.legitimate_count))
        risk_table.add_row("Suspicious", str(result.risk_score.suspicious_count))
        risk_table.add_row("Critical", str(result.risk_score.critical_count))
        risk_table.add_row("Scan Duration", f"{result.scan_duration_seconds:.1f}s")
        console.print(risk_table)

        if result.suspicious_accounts:
            sus_table = Table(title="Suspicious Accounts", box=box.ROUNDED)
            sus_table.add_column("Account", style="red bold")
            sus_table.add_column("Type")
            sus_table.add_column("Risk")
            sus_table.add_column("Can DCSync")
            sus_table.add_column("Notes")

            for account in result.suspicious_accounts:
                risk_style = {
                    RiskLevel.CRITICAL: "red bold",
                    RiskLevel.HIGH: "red",
                    RiskLevel.MEDIUM: "yellow",
                }.get(account.risk_level, "white")

                sus_table.add_row(
                    account.sam_account_name,
                    account.account_type.value,
                    Text(account.risk_level.value.upper(), style=risk_style),
                    "YES" if account.can_dcsync else "No",
                    "; ".join(account.notes[:2]) if account.notes else "-",
                )
            console.print(sus_table)

        if result.legitimate_accounts:
            leg_table = Table(title="Legitimate Accounts", box=box.ROUNDED)
            leg_table.add_column("Account", style="cyan")
            leg_table.add_column("Type")
            leg_table.add_column("Rights")

            for account in result.legitimate_accounts:
                rights = []
                if account.has_get_changes:
                    rights.append("Get-Changes")
                if account.has_get_changes_all:
                    rights.append("Get-Changes-All")
                leg_table.add_row(
                    account.sam_account_name,
                    account.account_type.value,
                    ", ".join(rights),
                )
            console.print(leg_table)

        if args.output:
            output_data = result.to_json()
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(output_data)
            console.print(f"\n[green]Results saved to {args.output}[/green]")

        return 0

    except Exception as exc:
        console.print(f"\n[red]Error: {exc}[/red]")
        logger.exception("Audit failed")
        return 1
    finally:
        auditor.disconnect()


def cmd_monitor(args: argparse.Namespace) -> int:
    """Execute the monitor command."""
    print_banner()
    console.print("\n[bold]Starting DCSync rights monitoring...[/bold]\n")

    auditor = create_auditor(args)
    baseline_mgr = BaselineManager(baseline_path=args.baseline_file)

    if not baseline_mgr.load():
        console.print("[red]Error: Could not load baseline file.[/red]")
        console.print("[yellow]Run 'baseline create' first to create a baseline.[/yellow]")
        return 1

    monitor = DCSyncMonitor(auditor=auditor, baseline_manager=baseline_mgr)

    try:
        auditor.connect()
        comparison = monitor.run_monitoring_cycle()

        if comparison["new_accounts"]:
            console.print(Panel(
                f"[red bold]ALERT: {len(comparison['new_accounts'])} new account(s) with DCSync rights![/red bold]",
                border_style="red",
            ))
            for alert in comparison["new_accounts"]:
                console.print(f"  [red]- {alert['message']}[/red]")

        if comparison["unapproved"]:
            console.print(Panel(
                f"[yellow bold]WARNING: {len(comparison['unapproved'])} unapproved account(s)[/yellow bold]",
                border_style="yellow",
            ))
            for alert in comparison["unapproved"]:
                console.print(f"  [yellow]- {alert['message']}[/yellow]")

        if comparison["changed"]:
            console.print(f"\n[cyan]Changed accounts: {len(comparison['changed'])}[/cyan]")
            for change in comparison["changed"]:
                console.print(f"  - {change['message']}")

        if comparison["removed_accounts"]:
            console.print(f"\n[green]Removed accounts: {len(comparison['removed_accounts'])}[/green]")

        if not comparison["new_accounts"] and not comparison["unapproved"]:
            console.print("\n[green]No anomalies detected. All accounts match baseline.[/green]")

        if args.export_rules:
            exported = monitor.export_detection_rules(args.export_rules)
            console.print(f"\n[green]Exported {len(exported)} detection rules to {args.export_rules}[/green]")

        return 0

    except Exception as exc:
        console.print(f"\n[red]Error: {exc}[/red]")
        logger.exception("Monitoring failed")
        return 1
    finally:
        auditor.disconnect()


def cmd_harden(args: argparse.Namespace) -> int:
    """Execute the harden command."""
    print_banner()
    console.print("\n[bold]Generating hardening recommendations...[/bold]\n")

    auditor = create_auditor(args)

    try:
        auditor.connect()
        result = auditor.audit()
        hardener = DCSyncHardener(result)
        recommendations = hardener.analyze()

        rec_table = Table(title="Hardening Recommendations", box=box.ROUNDED)
        rec_table.add_column("ID", style="cyan")
        rec_table.add_column("Priority")
        rec_table.add_column("Title")
        rec_table.add_column("Risk Reduction")
        rec_table.add_column("Effort")

        for rec in recommendations:
            priority_style = {1: "red bold", 2: "yellow", 3: "green"}.get(rec.priority, "white")
            rec_table.add_row(
                rec.rec_id,
                Text(f"P{rec.priority}", style=priority_style),
                rec.title[:60] + "..." if len(rec.title) > 60 else rec.title,
                f"{rec.risk_reduction:.0f}%",
                rec.effort,
            )
        console.print(rec_table)

        if args.export_scripts:
            exported = hardener.export_powershell_scripts(args.export_scripts)
            console.print(f"\n[green]Exported {len(exported)} remediation scripts to {args.export_scripts}[/green]")

        if args.output:
            plan = hardener.get_remediation_plan()
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump(plan, fh, indent=2, default=str)
            console.print(f"\n[green]Remediation plan saved to {args.output}[/green]")

        return 0

    except Exception as exc:
        console.print(f"\n[red]Error: {exc}[/red]")
        logger.exception("Hardening analysis failed")
        return 1
    finally:
        auditor.disconnect()


def cmd_baseline(args: argparse.Namespace) -> int:
    """Execute the baseline command."""
    print_banner()

    if args.action == "create":
        console.print("\n[bold]Creating DCSync rights baseline...[/bold]\n")
        auditor = create_auditor(args)

        try:
            auditor.connect()
            result = auditor.audit()
            baseline_mgr = BaselineManager(baseline_path=args.baseline_file)
            count = baseline_mgr.create_from_audit(result, approved_by=args.approved_by or "auto")
            baseline_mgr.save()
            console.print(f"[green]Baseline created with {count} entries: {args.baseline_file}[/green]")
            return 0
        except Exception as exc:
            console.print(f"[red]Error: {exc}[/red]")
            return 1
        finally:
            auditor.disconnect()

    elif args.action == "show":
        baseline_mgr = BaselineManager(baseline_path=args.baseline_file)
        if not baseline_mgr.load():
            console.print("[red]Could not load baseline file.[/red]")
            return 1

        table = Table(title="DCSync Rights Baseline", box=box.ROUNDED)
        table.add_column("Account", style="cyan")
        table.add_column("SID")
        table.add_column("Type")
        table.add_column("Approved")
        table.add_column("Rights")

        for entry in baseline_mgr.entries:
            approved_style = "green" if entry.approved else "red"
            table.add_row(
                entry.sam_account_name,
                entry.sid[:20] + "...",
                entry.account_type.value,
                Text("Yes" if entry.approved else "No", style=approved_style),
                ", ".join(entry.rights),
            )
        console.print(table)
        return 0

    return 1


def cmd_report(args: argparse.Namespace) -> int:
    """Execute the report command."""
    print_banner()
    console.print("\n[bold]Generating report...[/bold]\n")

    auditor = create_auditor(args)

    try:
        auditor.connect()
        result = auditor.audit()

        hardener = DCSyncHardener(result)
        recommendations = hardener.analyze()

        monitor = DCSyncMonitor(auditor=auditor, baseline_manager=BaselineManager())
        detection_rules = monitor.generate_all_detection_rules()

        config = ReportConfig(
            title=args.title or "DCSyncAudit-AD Report",
            author=args.author or "Ayi NEDJIMI",
            output_format=args.format,
            output_path=args.output_dir or ".",
            language=args.language or "en",
        )

        reporter = DCSyncReporter(
            audit_result=result,
            config=config,
            recommendations=recommendations,
            detection_rules=detection_rules,
        )
        filepath = reporter.generate()
        console.print(f"\n[green]Report generated: {filepath}[/green]")
        return 0

    except Exception as exc:
        console.print(f"\n[red]Error: {exc}[/red]")
        logger.exception("Report generation failed")
        return 1
    finally:
        auditor.disconnect()


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser."""
    parser = argparse.ArgumentParser(
        prog="dcsyncaudit-ad",
        description=(
            "DCSyncAudit-AD - Active Directory DCSync Rights Auditor. "
            "Defensive security tool for auditing replication rights. "
            "DISCLAIMER: For authorized security auditing only."
        ),
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--log-file", help="Log file path")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-s", "--server", required=True, help="LDAP server hostname or IP")
    common.add_argument("-d", "--domain", required=True, help="AD domain name")
    common.add_argument("-u", "--username", help="Username (DOMAIN\\\\user)")
    common.add_argument("-p", "--password", help="Password")
    common.add_argument("--no-ssl", action="store_true", help="Use LDAP instead of LDAPS")
    common.add_argument("--kerberos", action="store_true", help="Use Kerberos authentication")
    common.add_argument("--port", type=int, help="Override LDAP port")
    common.add_argument("--base-dn", help="Override base DN")
    common.add_argument("--legitimate-groups", help="Comma-separated additional legitimate groups")
    common.add_argument("--stale-days", type=int, default=180, help="Days to consider an account stale")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    audit_parser = subparsers.add_parser("audit", parents=[common], help="Perform DCSync rights audit")
    audit_parser.add_argument("-o", "--output", help="Output file for JSON results")

    monitor_parser = subparsers.add_parser("monitor", parents=[common], help="Monitor DCSync rights changes")
    monitor_parser.add_argument("--baseline-file", default="dcsync_baseline.json", help="Baseline file path")
    monitor_parser.add_argument("--export-rules", help="Export detection rules to directory")

    harden_parser = subparsers.add_parser("harden", parents=[common], help="Generate hardening recommendations")
    harden_parser.add_argument("-o", "--output", help="Output file for remediation plan")
    harden_parser.add_argument("--export-scripts", help="Export PowerShell scripts to directory")

    baseline_parser = subparsers.add_parser("baseline", parents=[common], help="Manage baseline")
    baseline_parser.add_argument("action", choices=["create", "show"], help="Baseline action")
    baseline_parser.add_argument("--baseline-file", default="dcsync_baseline.json", help="Baseline file path")
    baseline_parser.add_argument("--approved-by", help="Name for baseline approval")

    report_parser = subparsers.add_parser("report", parents=[common], help="Generate reports")
    report_parser.add_argument("--format", choices=["html", "json", "markdown"], default="html", help="Report format")
    report_parser.add_argument("--output-dir", default=".", help="Output directory")
    report_parser.add_argument("--title", help="Report title")
    report_parser.add_argument("--author", help="Report author")
    report_parser.add_argument("--language", choices=["en", "fr"], default="en", help="Report language")

    return parser


def main() -> int:
    """Main entry point for the CLI."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 0

    setup_logging(verbose=args.verbose, log_file=args.log_file)

    commands = {
        "audit": cmd_audit,
        "monitor": cmd_monitor,
        "harden": cmd_harden,
        "baseline": cmd_baseline,
        "report": cmd_report,
    }

    handler = commands.get(args.command)
    if handler:
        return handler(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
