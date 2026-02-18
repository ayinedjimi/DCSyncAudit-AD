"""
Tests for DCSyncAudit-AD Monitor Module
==========================================

Unit tests for baseline management, monitoring comparison,
and detection rule generation.

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import json
import os
import tempfile
from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest

from dcsyncaudit_ad.monitor import BaselineManager, DCSyncMonitor
from dcsyncaudit_ad.auditor import DCSyncAuditor
from dcsyncaudit_ad.models import (
    AuditResult,
    DCSyncAccount,
    BaselineEntry,
    DetectionRule,
    RiskLevel,
    RiskScore,
    AccountType,
)


class TestBaselineManager:
    """Tests for the BaselineManager class."""

    def test_init_default_path(self):
        mgr = BaselineManager()
        assert mgr.baseline_path == "dcsync_baseline.json"
        assert len(mgr.entries) == 0

    def test_init_custom_path(self):
        mgr = BaselineManager(baseline_path="/tmp/custom_baseline.json")
        assert mgr.baseline_path == "/tmp/custom_baseline.json"

    def test_load_nonexistent_file(self):
        mgr = BaselineManager(baseline_path="/tmp/nonexistent_baseline_12345.json")
        result = mgr.load()
        assert result is False

    def test_save_and_load(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            temp_path = f.name

        try:
            mgr = BaselineManager(baseline_path=temp_path)
            mgr.entries = [
                BaselineEntry(
                    sam_account_name="DC01$",
                    sid="S-1-5-21-123-456-789-1000",
                    distinguished_name="CN=DC01,DC=corp,DC=local",
                    account_type=AccountType.DOMAIN_CONTROLLER,
                    rights=["DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"],
                    approved=True,
                    approved_by="admin",
                    approved_date=datetime(2024, 1, 1),
                ),
                BaselineEntry(
                    sam_account_name="suspect",
                    sid="S-1-5-21-123-456-789-5555",
                    distinguished_name="CN=suspect,DC=corp,DC=local",
                    account_type=AccountType.USER_ACCOUNT,
                    rights=["DS-Replication-Get-Changes"],
                    approved=False,
                ),
            ]
            save_ok = mgr.save()
            assert save_ok is True

            mgr2 = BaselineManager(baseline_path=temp_path)
            load_ok = mgr2.load()
            assert load_ok is True
            assert len(mgr2.entries) == 2
            assert mgr2.entries[0].sam_account_name == "DC01$"
            assert mgr2.entries[0].approved is True
            assert mgr2.entries[1].approved is False
        finally:
            os.unlink(temp_path)

    def test_create_from_audit(self):
        result = AuditResult(domain="corp.local", domain_dn="DC=corp,DC=local")
        result.accounts = [
            DCSyncAccount(
                distinguished_name="CN=DC01,DC=corp,DC=local",
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                account_type=AccountType.DOMAIN_CONTROLLER,
                risk_level=RiskLevel.LEGITIMATE,
                has_get_changes=True,
                has_get_changes_all=True,
            ),
            DCSyncAccount(
                distinguished_name="CN=hacker,DC=corp,DC=local",
                sam_account_name="hacker",
                sid="S-1-5-21-123-456-789-5555",
                account_type=AccountType.USER_ACCOUNT,
                risk_level=RiskLevel.CRITICAL,
                has_get_changes=True,
                has_get_changes_all=True,
            ),
        ]

        mgr = BaselineManager()
        count = mgr.create_from_audit(result, approved_by="test_admin")
        assert count == 2

        approved = [e for e in mgr.entries if e.approved]
        not_approved = [e for e in mgr.entries if not e.approved]
        assert len(approved) == 1
        assert approved[0].sam_account_name == "DC01$"
        assert len(not_approved) == 1
        assert not_approved[0].sam_account_name == "hacker"

    def test_get_approved_sids(self):
        mgr = BaselineManager()
        mgr.entries = [
            BaselineEntry(
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                distinguished_name="CN=DC01,DC=corp,DC=local",
                account_type=AccountType.DOMAIN_CONTROLLER,
                rights=["DS-Replication-Get-Changes"],
                approved=True,
            ),
            BaselineEntry(
                sam_account_name="suspect",
                sid="S-1-5-21-123-456-789-5555",
                distinguished_name="CN=suspect,DC=corp,DC=local",
                account_type=AccountType.USER_ACCOUNT,
                rights=["DS-Replication-Get-Changes"],
                approved=False,
            ),
        ]
        approved = mgr.get_approved_sids()
        assert "S-1-5-21-123-456-789-1000" in approved
        assert "S-1-5-21-123-456-789-5555" not in approved

    def test_find_by_sid(self):
        mgr = BaselineManager()
        mgr.entries = [
            BaselineEntry(
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                distinguished_name="CN=DC01,DC=corp,DC=local",
                account_type=AccountType.DOMAIN_CONTROLLER,
                rights=[],
            ),
        ]
        found = mgr.find_by_sid("S-1-5-21-123-456-789-1000")
        assert found is not None
        assert found.sam_account_name == "DC01$"

        not_found = mgr.find_by_sid("S-1-5-21-999-999-999-9999")
        assert not_found is None

    def test_approve_entry(self):
        mgr = BaselineManager()
        mgr.entries = [
            BaselineEntry(
                sam_account_name="suspect",
                sid="S-1-5-21-123-456-789-5555",
                distinguished_name="CN=suspect,DC=corp,DC=local",
                account_type=AccountType.USER_ACCOUNT,
                rights=[],
                approved=False,
            ),
        ]
        result = mgr.approve_entry("S-1-5-21-123-456-789-5555", approved_by="admin")
        assert result is True
        assert mgr.entries[0].approved is True
        assert mgr.entries[0].approved_by == "admin"

    def test_revoke_entry(self):
        mgr = BaselineManager()
        mgr.entries = [
            BaselineEntry(
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                distinguished_name="CN=DC01,DC=corp,DC=local",
                account_type=AccountType.DOMAIN_CONTROLLER,
                rights=[],
                approved=True,
            ),
        ]
        result = mgr.revoke_entry("S-1-5-21-123-456-789-1000", notes="Revoked for testing")
        assert result is True
        assert mgr.entries[0].approved is False
        assert mgr.entries[0].notes == "Revoked for testing"

    def test_load_invalid_json(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("{invalid json}")
            temp_path = f.name
        try:
            mgr = BaselineManager(baseline_path=temp_path)
            result = mgr.load()
            assert result is False
        finally:
            os.unlink(temp_path)


class TestDCSyncMonitor:
    """Tests for the DCSyncMonitor class."""

    def setup_method(self):
        self.auditor = MagicMock(spec=DCSyncAuditor)
        self.baseline = BaselineManager()
        self.baseline.entries = [
            BaselineEntry(
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                distinguished_name="CN=DC01,DC=corp,DC=local",
                account_type=AccountType.DOMAIN_CONTROLLER,
                rights=["DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"],
                approved=True,
            ),
            BaselineEntry(
                sam_account_name="Domain Admins",
                sid="S-1-5-21-123-456-789-512",
                distinguished_name="CN=Domain Admins,CN=Users,DC=corp,DC=local",
                account_type=AccountType.DOMAIN_ADMIN,
                rights=["DS-Replication-Get-Changes", "DS-Replication-Get-Changes-All"],
                approved=True,
            ),
        ]
        self.monitor = DCSyncMonitor(
            auditor=self.auditor,
            baseline_manager=self.baseline,
        )

    def test_compare_no_changes(self):
        result = AuditResult(domain="corp.local", domain_dn="DC=corp,DC=local")
        result.accounts = [
            DCSyncAccount(
                distinguished_name="CN=DC01,DC=corp,DC=local",
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                account_type=AccountType.DOMAIN_CONTROLLER,
                risk_level=RiskLevel.LEGITIMATE,
                has_get_changes=True,
                has_get_changes_all=True,
            ),
            DCSyncAccount(
                distinguished_name="CN=Domain Admins,CN=Users,DC=corp,DC=local",
                sam_account_name="Domain Admins",
                sid="S-1-5-21-123-456-789-512",
                account_type=AccountType.DOMAIN_ADMIN,
                risk_level=RiskLevel.LEGITIMATE,
                has_get_changes=True,
                has_get_changes_all=True,
            ),
        ]

        comparison = self.monitor.compare_with_baseline(result)
        assert len(comparison["new_accounts"]) == 0
        assert len(comparison["removed_accounts"]) == 0
        assert len(comparison["unapproved"]) == 0

    def test_detect_new_account(self):
        result = AuditResult(domain="corp.local", domain_dn="DC=corp,DC=local")
        result.accounts = [
            DCSyncAccount(
                distinguished_name="CN=DC01,DC=corp,DC=local",
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                account_type=AccountType.DOMAIN_CONTROLLER,
                risk_level=RiskLevel.LEGITIMATE,
            ),
            DCSyncAccount(
                distinguished_name="CN=Domain Admins,CN=Users,DC=corp,DC=local",
                sam_account_name="Domain Admins",
                sid="S-1-5-21-123-456-789-512",
                account_type=AccountType.DOMAIN_ADMIN,
                risk_level=RiskLevel.LEGITIMATE,
            ),
            DCSyncAccount(
                distinguished_name="CN=hacker,DC=corp,DC=local",
                sam_account_name="hacker",
                sid="S-1-5-21-123-456-789-9999",
                account_type=AccountType.USER_ACCOUNT,
                risk_level=RiskLevel.CRITICAL,
            ),
        ]

        comparison = self.monitor.compare_with_baseline(result)
        assert len(comparison["new_accounts"]) == 1
        assert comparison["new_accounts"][0]["type"] == "NEW_DCSYNC_ACCOUNT"
        assert "hacker" in comparison["new_accounts"][0]["message"]

    def test_detect_removed_account(self):
        result = AuditResult(domain="corp.local", domain_dn="DC=corp,DC=local")
        result.accounts = [
            DCSyncAccount(
                distinguished_name="CN=DC01,DC=corp,DC=local",
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                account_type=AccountType.DOMAIN_CONTROLLER,
                risk_level=RiskLevel.LEGITIMATE,
            ),
        ]

        comparison = self.monitor.compare_with_baseline(result)
        assert len(comparison["removed_accounts"]) == 1
        assert comparison["removed_accounts"][0]["sam_account_name"] == "Domain Admins"

    def test_generate_sigma_rules(self):
        rules = self.monitor.generate_sigma_rules()
        assert len(rules) >= 3
        for rule in rules:
            assert isinstance(rule, DetectionRule)
            assert rule.format_type == "sigma"
            assert "T1003.006" in rule.mitre_technique

    def test_generate_kql_queries(self):
        rules = self.monitor.generate_kql_queries()
        assert len(rules) >= 2
        for rule in rules:
            assert rule.format_type == "kql"
            assert "SecurityEvent" in rule.rule_content

    def test_generate_splunk_queries(self):
        rules = self.monitor.generate_splunk_queries()
        assert len(rules) >= 2
        for rule in rules:
            assert rule.format_type == "spl"
            assert "index=" in rule.rule_content or "EventCode" in rule.rule_content

    def test_generate_all_rules(self):
        rules = self.monitor.generate_all_detection_rules()
        formats = {r.format_type for r in rules}
        assert "sigma" in formats
        assert "kql" in formats
        assert "spl" in formats

    def test_export_detection_rules(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            exported = self.monitor.export_detection_rules(output_dir=tmpdir)
            assert len(exported) > 0
            for rule_id, filepath in exported.items():
                assert os.path.exists(filepath)

            summary_path = os.path.join(tmpdir, "rules_summary.json")
            assert os.path.exists(summary_path)

    def test_event_log_queries(self):
        queries = self.monitor.get_event_log_queries()
        assert "eventlog_xml_4662_replication" in queries
        assert "eventlog_xml_5136_acl_change" in queries
        assert "powershell_4662_query" in queries
        assert "1131f6aa" in queries["eventlog_xml_4662_replication"]

    def test_monitoring_summary(self):
        self.monitor.alerts = [
            {"type": "NEW_DCSYNC_ACCOUNT", "severity": "critical"},
            {"type": "UNAPPROVED_DCSYNC_ACCOUNT", "severity": "high"},
            {"type": "CHANGED_DCSYNC_RIGHTS", "severity": "medium"},
        ]
        summary = self.monitor.get_monitoring_summary()
        assert summary["total_alerts"] == 3
        assert summary["critical"] == 1
        assert summary["high"] == 1
        assert summary["medium"] == 1


class TestDetectionRule:
    """Tests for DetectionRule model."""

    def test_to_dict(self):
        rule = DetectionRule(
            rule_id="test-001",
            name="Test Rule",
            description="A test detection rule",
            format_type="sigma",
            rule_content="test content",
            severity="high",
        )
        d = rule.to_dict()
        assert d["rule_id"] == "test-001"
        assert d["mitre_technique"] == "T1003.006"
        assert d["severity"] == "high"

    def test_default_mitre(self):
        rule = DetectionRule(
            rule_id="test-002",
            name="Test",
            description="Test",
            format_type="kql",
            rule_content="content",
            severity="critical",
        )
        assert rule.mitre_technique == "T1003.006"
        assert rule.mitre_tactic == "Credential Access"


class TestBaselineEntry:
    """Tests for BaselineEntry model."""

    def test_to_dict(self):
        entry = BaselineEntry(
            sam_account_name="DC01$",
            sid="S-1-5-21-123-456-789-1000",
            distinguished_name="CN=DC01,DC=corp,DC=local",
            account_type=AccountType.DOMAIN_CONTROLLER,
            rights=["DS-Replication-Get-Changes"],
            approved=True,
            approved_by="admin",
            approved_date=datetime(2024, 6, 15),
        )
        d = entry.to_dict()
        assert d["sam_account_name"] == "DC01$"
        assert d["approved"] is True
        assert d["approved_by"] == "admin"
        assert d["account_type"] == "domain_controller"
