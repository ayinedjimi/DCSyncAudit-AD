"""
DCSyncAudit-AD - Report Generator
====================================

Generates comprehensive reports for DCSync rights audits in multiple
formats: HTML, JSON, and Markdown. Reports include:
- Summary dashboard with risk scoring
- Tables of accounts with DCSync rights (legitimate vs suspicious)
- Timeline of findings
- Risk scoring breakdown

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import json
import logging
import os
from datetime import datetime
from typing import List, Optional, Dict, Any

from .models import (
    AuditResult,
    DCSyncAccount,
    HardeningRecommendation,
    DetectionRule,
    ReportConfig,
    RiskLevel,
    AccountType,
)

logger = logging.getLogger("dcsyncaudit_ad.reporter")


class DCSyncReporter:
    """
    Report generator for DCSync audit results.

    Produces formatted reports in HTML, JSON, and Markdown formats
    with risk scoring, account classification, and remediation guidance.
    """

    def __init__(
        self,
        audit_result: AuditResult,
        config: Optional[ReportConfig] = None,
        recommendations: Optional[List[HardeningRecommendation]] = None,
        detection_rules: Optional[List[DetectionRule]] = None,
    ):
        """
        Initialize the reporter.

        Args:
            audit_result: The audit result to report on.
            config: Report configuration.
            recommendations: Optional hardening recommendations.
            detection_rules: Optional detection rules to include.
        """
        self.audit_result = audit_result
        self.config = config or ReportConfig()
        self.recommendations = recommendations or []
        self.detection_rules = detection_rules or []

    def generate(self) -> str:
        """Generate the report in the configured format."""
        format_handlers = {
            "html": self._generate_html,
            "json": self._generate_json,
            "markdown": self._generate_markdown,
        }

        handler = format_handlers.get(self.config.output_format, self._generate_json)
        content = handler()

        ext_map = {"html": "html", "json": "json", "markdown": "md"}
        ext = ext_map.get(self.config.output_format, "json")
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"dcsync_audit_report_{timestamp}.{ext}"
        filepath = os.path.join(self.config.output_path, filename)

        try:
            os.makedirs(self.config.output_path, exist_ok=True)
            with open(filepath, "w", encoding="utf-8") as fh:
                fh.write(content)
            logger.info("Report saved to %s", filepath)
        except IOError as exc:
            logger.error("Error saving report: %s", exc)

        return filepath

    def _generate_html(self) -> str:
        """Generate an HTML report."""
        risk_score = self.audit_result.risk_score
        risk_color = self._get_risk_color(risk_score.overall_score)

        accounts_html = self._generate_accounts_html()
        recommendations_html = self._generate_recommendations_html()
        breakdown_html = self._generate_breakdown_html()

        html = f"""<!DOCTYPE html>
<html lang="{self.config.language}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{self.config.title}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; color: #333; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); color: white; padding: 30px; border-radius: 10px; margin-bottom: 20px; }}
        .header h1 {{ font-size: 2em; margin-bottom: 10px; }}
        .header .subtitle {{ opacity: 0.8; font-size: 1.1em; }}
        .disclaimer {{ background: #fff3cd; border: 1px solid #ffc107; padding: 15px; border-radius: 5px; margin-bottom: 20px; }}
        .disclaimer strong {{ color: #856404; }}
        .dashboard {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 20px; }}
        .card {{ background: white; border-radius: 10px; padding: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .card h3 {{ font-size: 0.9em; color: #666; margin-bottom: 10px; text-transform: uppercase; }}
        .card .value {{ font-size: 2em; font-weight: bold; }}
        .risk-score {{ font-size: 3em !important; color: {risk_color}; }}
        .section {{ background: white; border-radius: 10px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .section h2 {{ color: #1a1a2e; border-bottom: 2px solid #e0e0e0; padding-bottom: 10px; margin-bottom: 15px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th {{ background: #1a1a2e; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #eee; }}
        tr:hover {{ background: #f8f9fa; }}
        .badge {{ display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 0.8em; font-weight: bold; }}
        .badge-critical {{ background: #dc3545; color: white; }}
        .badge-high {{ background: #fd7e14; color: white; }}
        .badge-medium {{ background: #ffc107; color: #333; }}
        .badge-low {{ background: #28a745; color: white; }}
        .badge-legitimate {{ background: #17a2b8; color: white; }}
        .footer {{ text-align: center; padding: 20px; color: #666; font-size: 0.9em; }}
        .progress-bar {{ width: 100%; height: 20px; background: #e0e0e0; border-radius: 10px; overflow: hidden; }}
        .progress-fill {{ height: 100%; border-radius: 10px; transition: width 0.5s; }}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>{self.config.title}</h1>
        <div class="subtitle">
            Domain: {self.audit_result.domain} | Generated: {self.audit_result.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}
            {f' | Author: {self.config.author}' if self.config.author else ''}
        </div>
    </div>

    <div class="disclaimer">
        <strong>DISCLAIMER:</strong> This report is generated for authorized security auditing purposes only.
        DCSyncAudit-AD performs READ-ONLY analysis and does NOT exploit any vulnerabilities.
        Unauthorized use is strictly prohibited.
    </div>

    <div class="dashboard">
        <div class="card">
            <h3>Risk Score</h3>
            <div class="value risk-score">{risk_score.overall_score:.0f}</div>
            <div>/100</div>
        </div>
        <div class="card">
            <h3>Total Accounts</h3>
            <div class="value">{risk_score.total_dcsync_accounts}</div>
        </div>
        <div class="card">
            <h3>Legitimate</h3>
            <div class="value" style="color: #17a2b8;">{risk_score.legitimate_count}</div>
        </div>
        <div class="card">
            <h3>Suspicious</h3>
            <div class="value" style="color: #dc3545;">{risk_score.suspicious_count}</div>
        </div>
        <div class="card">
            <h3>Scan Duration</h3>
            <div class="value">{self.audit_result.scan_duration_seconds:.1f}s</div>
        </div>
    </div>

    {breakdown_html}
    {accounts_html}
    {recommendations_html}

    <div class="footer">
        Generated by DCSyncAudit-AD v1.0.0 | Author: {self.config.author}<br>
        For authorized security auditing only.
    </div>
</div>
</body>
</html>"""

        return html

    def _generate_accounts_html(self) -> str:
        """Generate HTML table for accounts."""
        legitimate = self.audit_result.legitimate_accounts
        suspicious = self.audit_result.suspicious_accounts
        medium = self.audit_result.medium_risk_accounts

        rows_suspicious = ""
        for a in suspicious:
            badge = f'<span class="badge badge-{a.risk_level.value}">{a.risk_level.value.upper()}</span>'
            rights = []
            if a.has_get_changes:
                rights.append("Get-Changes")
            if a.has_get_changes_all:
                rights.append("Get-Changes-All")
            notes = "; ".join(a.notes) if a.notes else "-"
            rows_suspicious += f"""
            <tr>
                <td>{a.sam_account_name}</td>
                <td>{a.account_type.value}</td>
                <td>{badge}</td>
                <td>{', '.join(rights)}</td>
                <td>{'Yes' if a.is_enabled else 'No'}</td>
                <td>{a.password_last_set.strftime('%Y-%m-%d') if a.password_last_set else 'N/A'}</td>
                <td>{notes}</td>
            </tr>"""

        rows_legitimate = ""
        for a in legitimate:
            rights = []
            if a.has_get_changes:
                rights.append("Get-Changes")
            if a.has_get_changes_all:
                rights.append("Get-Changes-All")
            rows_legitimate += f"""
            <tr>
                <td>{a.sam_account_name}</td>
                <td>{a.account_type.value}</td>
                <td><span class="badge badge-legitimate">LEGITIMATE</span></td>
                <td>{', '.join(rights)}</td>
                <td>{'Yes' if a.is_enabled else 'No'}</td>
                <td>{a.password_last_set.strftime('%Y-%m-%d') if a.password_last_set else 'N/A'}</td>
                <td>Default legitimate holder</td>
            </tr>"""

        return f"""
    <div class="section">
        <h2>Suspicious Accounts ({len(suspicious)})</h2>
        <table>
            <tr><th>Account</th><th>Type</th><th>Risk</th><th>Rights</th><th>Enabled</th><th>Pwd Last Set</th><th>Notes</th></tr>
            {rows_suspicious if rows_suspicious else '<tr><td colspan="7">No suspicious accounts found</td></tr>'}
        </table>
    </div>
    <div class="section">
        <h2>Legitimate Accounts ({len(legitimate)})</h2>
        <table>
            <tr><th>Account</th><th>Type</th><th>Status</th><th>Rights</th><th>Enabled</th><th>Pwd Last Set</th><th>Notes</th></tr>
            {rows_legitimate if rows_legitimate else '<tr><td colspan="7">No legitimate accounts found</td></tr>'}
        </table>
    </div>"""

    def _generate_breakdown_html(self) -> str:
        """Generate HTML for risk score breakdown."""
        breakdown = self.audit_result.risk_score.breakdown
        if not breakdown:
            return ""

        bars = ""
        for category, score in breakdown.items():
            if score > 0:
                color = self._get_risk_color(score * 3)
                label = category.replace("_", " ").title()
                bars += f"""
                <div style="margin-bottom: 10px;">
                    <div style="display: flex; justify-content: space-between; margin-bottom: 3px;">
                        <span>{label}</span><span>{score:.1f} pts</span>
                    </div>
                    <div class="progress-bar">
                        <div class="progress-fill" style="width: {min(score * 2.5, 100):.0f}%; background: {color};"></div>
                    </div>
                </div>"""

        return f"""
    <div class="section">
        <h2>Risk Score Breakdown</h2>
        {bars}
    </div>"""

    def _generate_recommendations_html(self) -> str:
        """Generate HTML for recommendations."""
        if not self.recommendations:
            return ""

        rows = ""
        for rec in self.recommendations:
            priority_badge = {1: "critical", 2: "high", 3: "medium"}.get(rec.priority, "low")
            steps = "<ol>" + "".join(f"<li>{s}</li>" for s in rec.remediation_steps) + "</ol>"
            rows += f"""
            <div class="card" style="margin-bottom: 10px;">
                <h3>
                    <span class="badge badge-{priority_badge}">P{rec.priority}</span>
                    {rec.title}
                </h3>
                <p>{rec.description}</p>
                <p><strong>Effort:</strong> {rec.effort} | <strong>Risk Reduction:</strong> {rec.risk_reduction:.0f}%</p>
                <details>
                    <summary>Remediation Steps</summary>
                    {steps}
                </details>
            </div>"""

        return f"""
    <div class="section">
        <h2>Hardening Recommendations ({len(self.recommendations)})</h2>
        {rows}
    </div>"""

    def _generate_json(self) -> str:
        """Generate a JSON report."""
        report = {
            "report_metadata": {
                "title": self.config.title,
                "author": self.config.author,
                "generated": datetime.utcnow().isoformat(),
                "generator": "DCSyncAudit-AD v1.0.0",
                "disclaimer": "For authorized security auditing only.",
            },
            "audit_result": self.audit_result.to_dict(),
            "recommendations": [r.to_dict() for r in self.recommendations],
            "detection_rules": [r.to_dict() for r in self.detection_rules],
        }
        return json.dumps(report, indent=2, default=str)

    def _generate_markdown(self) -> str:
        """Generate a Markdown report."""
        risk_score = self.audit_result.risk_score
        md = f"""# {self.config.title}

**Domain:** {self.audit_result.domain}
**Generated:** {self.audit_result.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}
**Author:** {self.config.author}

> **DISCLAIMER:** For authorized security auditing only. This tool performs READ-ONLY
> analysis and does NOT exploit any vulnerabilities.

---

## Executive Summary

| Metric | Value |
|--------|-------|
| Risk Score | **{risk_score.overall_score:.0f}/100** |
| Total Accounts with DCSync Rights | {risk_score.total_dcsync_accounts} |
| Legitimate Accounts | {risk_score.legitimate_count} |
| Suspicious Accounts | {risk_score.suspicious_count} |
| Critical Findings | {risk_score.critical_count} |
| Scan Duration | {self.audit_result.scan_duration_seconds:.1f}s |

---

## Suspicious Accounts

"""
        suspicious = self.audit_result.suspicious_accounts
        if suspicious:
            md += "| Account | Type | Risk | Rights | Enabled | Notes |\n"
            md += "|---------|------|------|--------|---------|-------|\n"
            for a in suspicious:
                rights = []
                if a.has_get_changes:
                    rights.append("Get-Changes")
                if a.has_get_changes_all:
                    rights.append("Get-Changes-All")
                notes = "; ".join(a.notes) if a.notes else "-"
                md += f"| {a.sam_account_name} | {a.account_type.value} | **{a.risk_level.value.upper()}** | {', '.join(rights)} | {'Yes' if a.is_enabled else 'No'} | {notes} |\n"
        else:
            md += "*No suspicious accounts found.*\n"

        md += "\n---\n\n## Legitimate Accounts\n\n"
        legitimate = self.audit_result.legitimate_accounts
        if legitimate:
            md += "| Account | Type | Rights | Enabled |\n"
            md += "|---------|------|--------|--------|\n"
            for a in legitimate:
                rights = []
                if a.has_get_changes:
                    rights.append("Get-Changes")
                if a.has_get_changes_all:
                    rights.append("Get-Changes-All")
                md += f"| {a.sam_account_name} | {a.account_type.value} | {', '.join(rights)} | {'Yes' if a.is_enabled else 'No'} |\n"

        if self.recommendations:
            md += "\n---\n\n## Hardening Recommendations\n\n"
            for rec in self.recommendations:
                md += f"### [{rec.rec_id}] {rec.title}\n\n"
                md += f"**Priority:** {rec.priority} | **Effort:** {rec.effort} | **Risk Reduction:** {rec.risk_reduction:.0f}%\n\n"
                md += f"{rec.description}\n\n"
                md += "**Remediation Steps:**\n"
                for i, step in enumerate(rec.remediation_steps, 1):
                    md += f"{i}. {step}\n"
                md += "\n"

        md += f"\n---\n\n*Generated by DCSyncAudit-AD v1.0.0 | Author: {self.config.author}*\n"
        md += "*For authorized security auditing only.*\n"

        return md

    @staticmethod
    def _get_risk_color(score: float) -> str:
        """Get a color for a risk score value."""
        if score >= 70:
            return "#dc3545"
        elif score >= 40:
            return "#fd7e14"
        elif score >= 20:
            return "#ffc107"
        else:
            return "#28a745"
