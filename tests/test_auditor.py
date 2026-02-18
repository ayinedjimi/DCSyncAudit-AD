"""
Tests for DCSyncAudit-AD Auditor Module
=========================================

Comprehensive unit tests for the DCSync rights auditor,
covering SID parsing, security descriptor parsing, account
classification, risk scoring, and audit logic.

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import struct
import uuid
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch, PropertyMock

import pytest

from dcsyncaudit_ad.auditor import (
    DCSyncAuditor,
    _parse_binary_sid,
    _binary_guid_to_string,
    _filetime_to_datetime,
    GUID_DS_REPLICATION_GET_CHANGES,
    GUID_DS_REPLICATION_GET_CHANGES_ALL,
    GUID_DS_REPLICATION_GET_CHANGES_FILTERED,
    UAC_ACCOUNTDISABLE,
    UAC_SERVER_TRUST_ACCOUNT,
)
from dcsyncaudit_ad.models import (
    DCSyncRight,
    DCSyncAccount,
    AuditResult,
    RiskScore,
    RiskLevel,
    AccountType,
    RightType,
)


class TestParseBinarySid:
    """Tests for the _parse_binary_sid function."""

    def test_empty_sid(self):
        assert _parse_binary_sid(b"") == ""

    def test_none_sid(self):
        assert _parse_binary_sid(None) == ""

    def test_short_sid(self):
        assert _parse_binary_sid(b"\x01\x02") == ""

    def test_valid_sid_s_1_5_21(self):
        """Test parsing a standard domain SID."""
        # S-1-5-21-1234567890-987654321-111222333-1001
        revision = 1
        sub_count = 5
        authority = b"\x00\x00\x00\x00\x00\x05"
        sub1 = struct.pack("<I", 21)
        sub2 = struct.pack("<I", 1234567890)
        sub3 = struct.pack("<I", 987654321)
        sub4 = struct.pack("<I", 111222333)
        sub5 = struct.pack("<I", 1001)
        raw = bytes([revision, sub_count]) + authority + sub1 + sub2 + sub3 + sub4 + sub5
        result = _parse_binary_sid(raw)
        assert result == "S-1-5-21-1234567890-987654321-111222333-1001"

    def test_builtin_administrators_sid(self):
        """Test parsing the BUILTIN\\Administrators SID S-1-5-32-544."""
        revision = 1
        sub_count = 2
        authority = b"\x00\x00\x00\x00\x00\x05"
        sub1 = struct.pack("<I", 32)
        sub2 = struct.pack("<I", 544)
        raw = bytes([revision, sub_count]) + authority + sub1 + sub2
        result = _parse_binary_sid(raw)
        assert result == "S-1-5-32-544"

    def test_single_sub_authority(self):
        """Test SID with single sub-authority."""
        revision = 1
        sub_count = 1
        authority = b"\x00\x00\x00\x00\x00\x05"
        sub1 = struct.pack("<I", 9)
        raw = bytes([revision, sub_count]) + authority + sub1
        result = _parse_binary_sid(raw)
        assert result == "S-1-5-9"


class TestBinaryGuidToString:
    """Tests for the _binary_guid_to_string function."""

    def test_empty_guid(self):
        assert _binary_guid_to_string(b"") == ""

    def test_none_guid(self):
        assert _binary_guid_to_string(None) == ""

    def test_short_guid(self):
        assert _binary_guid_to_string(b"\x01\x02\x03") == ""

    def test_valid_guid(self):
        """Test parsing a known GUID."""
        expected = GUID_DS_REPLICATION_GET_CHANGES
        guid_obj = uuid.UUID(expected)
        raw = guid_obj.bytes_le
        result = _binary_guid_to_string(raw)
        assert result == expected

    def test_replication_get_changes_all_guid(self):
        """Test parsing the Get-Changes-All GUID."""
        expected = GUID_DS_REPLICATION_GET_CHANGES_ALL
        guid_obj = uuid.UUID(expected)
        raw = guid_obj.bytes_le
        result = _binary_guid_to_string(raw)
        assert result == expected

    def test_replication_filtered_guid(self):
        """Test parsing the Get-Changes-In-Filtered-Set GUID."""
        expected = GUID_DS_REPLICATION_GET_CHANGES_FILTERED
        guid_obj = uuid.UUID(expected)
        raw = guid_obj.bytes_le
        result = _binary_guid_to_string(raw)
        assert result == expected


class TestFiletimeToDatetime:
    """Tests for the _filetime_to_datetime function."""

    def test_zero_filetime(self):
        assert _filetime_to_datetime(0) is None

    def test_none_filetime(self):
        assert _filetime_to_datetime(None) is None

    def test_max_filetime(self):
        """Test the 'never expires' filetime value."""
        assert _filetime_to_datetime(9223372036854775807) is None

    def test_valid_filetime(self):
        """Test converting a known filetime to datetime."""
        # 2024-01-01 00:00:00 UTC
        # Filetime: 133481856000000000
        ft = 133485408000000000
        result = _filetime_to_datetime(ft)
        assert result is not None
        assert result.year == 2024
        assert result.month == 1
        assert result.day == 1

    def test_epoch_filetime(self):
        """Test converting the Unix epoch filetime."""
        # Unix epoch (1970-01-01) in FILETIME
        ft = 116444736000000000
        result = _filetime_to_datetime(ft)
        assert result is not None
        assert result.year == 1970


class TestDCSyncAuditorInit:
    """Tests for DCSyncAuditor initialization."""

    def test_default_init(self):
        auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
        )
        assert auditor.server_address == "dc01.corp.local"
        assert auditor.domain == "corp.local"
        assert auditor.base_dn == "DC=corp,DC=local"
        assert auditor.use_ssl is True
        assert auditor.port == 636
        assert auditor.stale_days == 180

    def test_custom_base_dn(self):
        auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
            base_dn="DC=custom,DC=base",
        )
        assert auditor.base_dn == "DC=custom,DC=base"

    def test_no_ssl(self):
        auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
            use_ssl=False,
        )
        assert auditor.use_ssl is False
        assert auditor.port == 389

    def test_custom_port(self):
        auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
            port=3269,
        )
        assert auditor.port == 3269

    def test_additional_legitimate_groups(self):
        additional = {"Custom Replication Group", "SCCM Servers"}
        auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
            additional_legitimate=additional,
        )
        assert "Custom Replication Group" in auditor.legitimate_groups
        assert "SCCM Servers" in auditor.legitimate_groups
        assert "Domain Controllers" in auditor.legitimate_groups

    def test_subdomain_base_dn(self):
        auditor = DCSyncAuditor(
            server="dc01.sub.corp.local",
            domain="sub.corp.local",
        )
        assert auditor.base_dn == "DC=sub,DC=corp,DC=local"

    def test_custom_stale_days(self):
        auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
            stale_days=365,
        )
        assert auditor.stale_days == 365


class TestAccountClassification:
    """Tests for account classification logic."""

    def setup_method(self):
        self.auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
        )

    def test_classify_domain_controller(self):
        account_info = {
            "sAMAccountName": "DC01$",
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "userAccountControl": UAC_SERVER_TRUST_ACCOUNT,
            "memberOf": [],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.DOMAIN_CONTROLLER
        assert risk == RiskLevel.LEGITIMATE

    def test_classify_domain_admin_group(self):
        account_info = {
            "sAMAccountName": "Domain Admins",
            "objectClass": ["top", "group"],
            "userAccountControl": 0,
            "memberOf": [],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.DOMAIN_ADMIN
        assert risk == RiskLevel.LEGITIMATE

    def test_classify_enterprise_admins_group(self):
        account_info = {
            "sAMAccountName": "Enterprise Admins",
            "objectClass": ["top", "group"],
            "userAccountControl": 0,
            "memberOf": [],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.DOMAIN_ADMIN
        assert risk == RiskLevel.LEGITIMATE

    def test_classify_custom_group(self):
        account_info = {
            "sAMAccountName": "Custom Replication Group",
            "objectClass": ["top", "group"],
            "userAccountControl": 0,
            "memberOf": [],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.CUSTOM_GROUP
        assert risk == RiskLevel.HIGH

    def test_classify_domain_admin_member(self):
        account_info = {
            "sAMAccountName": "admin_user",
            "objectClass": ["top", "person", "user"],
            "userAccountControl": 0,
            "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.DOMAIN_ADMIN
        assert risk == RiskLevel.LEGITIMATE

    def test_classify_service_account_with_spn(self):
        account_info = {
            "sAMAccountName": "svc_backup",
            "objectClass": ["top", "person", "user"],
            "userAccountControl": 0,
            "memberOf": [],
            "servicePrincipalName": ["HTTP/svc_backup.corp.local"],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.SERVICE_ACCOUNT
        assert risk == RiskLevel.HIGH

    def test_classify_regular_user(self):
        account_info = {
            "sAMAccountName": "jdoe",
            "objectClass": ["top", "person", "user"],
            "userAccountControl": 0,
            "memberOf": [],
            "adminCount": None,
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.USER_ACCOUNT
        assert risk == RiskLevel.CRITICAL

    def test_classify_user_with_admin_count(self):
        account_info = {
            "sAMAccountName": "admin_former",
            "objectClass": ["top", "person", "user"],
            "userAccountControl": 0,
            "memberOf": [],
            "adminCount": 1,
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.DOMAIN_ADMIN
        assert risk == RiskLevel.MEDIUM

    def test_classify_computer_account(self):
        account_info = {
            "sAMAccountName": "WORKSTATION01$",
            "objectClass": ["top", "person", "user", "computer"],
            "userAccountControl": 0,
            "memberOf": [],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.COMPUTER_ACCOUNT
        assert risk == RiskLevel.HIGH

    def test_classify_uac_as_string(self):
        account_info = {
            "sAMAccountName": "DC02$",
            "objectClass": ["top", "computer"],
            "userAccountControl": str(UAC_SERVER_TRUST_ACCOUNT),
            "memberOf": [],
        }
        acc_type, risk = self.auditor._classify_account(account_info)
        assert acc_type == AccountType.DOMAIN_CONTROLLER
        assert risk == RiskLevel.LEGITIMATE


class TestRiskScoring:
    """Tests for risk score computation."""

    def test_empty_risk_score(self):
        risk = RiskScore()
        result = risk.compute()
        assert result == 0.0

    def test_suspicious_accounts_scoring(self):
        risk = RiskScore(suspicious_count=3)
        result = risk.compute()
        assert result == 30.0

    def test_critical_accounts_scoring(self):
        risk = RiskScore(critical_count=2)
        result = risk.compute()
        assert result == 40.0

    def test_max_score_cap(self):
        risk = RiskScore(
            suspicious_count=10,
            critical_count=10,
            non_dc_with_both_rights=10,
            disabled_with_rights=10,
            stale_accounts_with_rights=10,
            nested_group_paths=10,
        )
        result = risk.compute()
        assert result == 100.0

    def test_combined_scoring(self):
        risk = RiskScore(
            suspicious_count=1,
            critical_count=1,
            non_dc_with_both_rights=1,
        )
        result = risk.compute()
        assert result == 10.0 + 20.0 + 5.0

    def test_breakdown_populated(self):
        risk = RiskScore(suspicious_count=2)
        risk.compute()
        assert "suspicious_accounts" in risk.breakdown
        assert risk.breakdown["suspicious_accounts"] == 20.0

    def test_risk_score_to_dict(self):
        risk = RiskScore(total_dcsync_accounts=5, legitimate_count=3, suspicious_count=2)
        risk.compute()
        d = risk.to_dict()
        assert d["total_dcsync_accounts"] == 5
        assert d["legitimate_count"] == 3
        assert "breakdown" in d


class TestDCSyncAccount:
    """Tests for DCSyncAccount model."""

    def test_can_dcsync_both_rights(self):
        account = DCSyncAccount(
            distinguished_name="CN=test,DC=corp,DC=local",
            sam_account_name="test",
            sid="S-1-5-21-123-456-789-1001",
            account_type=AccountType.USER_ACCOUNT,
            risk_level=RiskLevel.CRITICAL,
            has_get_changes=True,
            has_get_changes_all=True,
        )
        assert account.can_dcsync is True

    def test_can_dcsync_only_get_changes(self):
        account = DCSyncAccount(
            distinguished_name="CN=test,DC=corp,DC=local",
            sam_account_name="test",
            sid="S-1-5-21-123-456-789-1001",
            account_type=AccountType.USER_ACCOUNT,
            risk_level=RiskLevel.MEDIUM,
            has_get_changes=True,
            has_get_changes_all=False,
        )
        assert account.can_dcsync is False

    def test_can_dcsync_no_rights(self):
        account = DCSyncAccount(
            distinguished_name="CN=test,DC=corp,DC=local",
            sam_account_name="test",
            sid="S-1-5-21-123-456-789-1001",
            account_type=AccountType.USER_ACCOUNT,
            risk_level=RiskLevel.LOW,
            has_get_changes=False,
            has_get_changes_all=False,
        )
        assert account.can_dcsync is False

    def test_to_dict(self):
        account = DCSyncAccount(
            distinguished_name="CN=test,DC=corp,DC=local",
            sam_account_name="test",
            sid="S-1-5-21-123-456-789-1001",
            account_type=AccountType.USER_ACCOUNT,
            risk_level=RiskLevel.CRITICAL,
            has_get_changes=True,
            has_get_changes_all=True,
            has_both_rights=True,
            notes=["Test note"],
        )
        d = account.to_dict()
        assert d["sam_account_name"] == "test"
        assert d["can_dcsync"] is True
        assert d["risk_level"] == "critical"
        assert d["notes"] == ["Test note"]


class TestAuditResult:
    """Tests for AuditResult model."""

    def test_legitimate_accounts_filter(self):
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
                distinguished_name="CN=hacker,DC=corp,DC=local",
                sam_account_name="hacker",
                sid="S-1-5-21-123-456-789-5555",
                account_type=AccountType.USER_ACCOUNT,
                risk_level=RiskLevel.CRITICAL,
            ),
        ]
        assert len(result.legitimate_accounts) == 1
        assert result.legitimate_accounts[0].sam_account_name == "DC01$"

    def test_suspicious_accounts_filter(self):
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
                distinguished_name="CN=hacker,DC=corp,DC=local",
                sam_account_name="hacker",
                sid="S-1-5-21-123-456-789-5555",
                account_type=AccountType.USER_ACCOUNT,
                risk_level=RiskLevel.CRITICAL,
            ),
            DCSyncAccount(
                distinguished_name="CN=svc,DC=corp,DC=local",
                sam_account_name="svc_test",
                sid="S-1-5-21-123-456-789-6666",
                account_type=AccountType.SERVICE_ACCOUNT,
                risk_level=RiskLevel.HIGH,
            ),
        ]
        assert len(result.suspicious_accounts) == 2

    def test_to_json(self):
        result = AuditResult(domain="corp.local", domain_dn="DC=corp,DC=local")
        json_str = result.to_json()
        assert "corp.local" in json_str
        assert "summary" in json_str

    def test_to_dict_summary(self):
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
        d = result.to_dict()
        assert d["summary"]["total"] == 1
        assert d["summary"]["legitimate"] == 1


class TestSecurityDescriptorParsing:
    """Tests for security descriptor parsing."""

    def setup_method(self):
        self.auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
        )

    def test_parse_empty_descriptor(self):
        result = self.auditor._parse_security_descriptor(b"")
        assert result == []

    def test_parse_short_descriptor(self):
        result = self.auditor._parse_security_descriptor(b"\x01\x00" * 5)
        assert isinstance(result, list)

    def test_parse_no_dacl(self):
        """Test descriptor with no DACL (offset=0)."""
        sd = bytearray(20)
        sd[0] = 1  # revision
        struct.pack_into("<H", sd, 2, 0x8000)  # control
        struct.pack_into("<I", sd, 16, 0)  # no DACL
        result = self.auditor._parse_security_descriptor(bytes(sd))
        assert result == []

    def test_parse_single_ace_allowed(self):
        """Test parsing a simple ACCESS_ALLOWED ACE."""
        # Build a minimal SD with one ACE
        # SID: S-1-5-21-100 (minimal)
        sid_bytes = bytes([1, 2]) + b"\x00\x00\x00\x00\x00\x05" + struct.pack("<I", 21) + struct.pack("<I", 100)
        ace_size = 4 + 4 + len(sid_bytes)  # header + mask + sid
        ace = struct.pack("<BBH", 0x00, 0x00, ace_size)  # type=0, flags=0
        ace += struct.pack("<I", 0x100)  # access mask
        ace += sid_bytes

        dacl = struct.pack("<BBH", 2, 0, 8 + len(ace))  # revision, pad, size
        dacl += struct.pack("<HH", 1, 0)  # ace count, pad
        dacl += ace

        sd = bytearray(20)
        sd[0] = 1
        struct.pack_into("<H", sd, 2, 0x8004)  # SE_DACL_PRESENT
        struct.pack_into("<I", sd, 16, 20)  # DACL at offset 20
        sd = bytes(sd) + dacl

        result = self.auditor._parse_security_descriptor(sd)
        assert len(result) == 1
        assert result[0]["ace_type"] == "ACCESS_ALLOWED"
        assert "S-1-5-21-100" in result[0]["trustee_sid"]

    def test_parse_object_ace_with_guid(self):
        """Test parsing an ACCESS_ALLOWED_OBJECT ACE with object type GUID."""
        guid_obj = uuid.UUID(GUID_DS_REPLICATION_GET_CHANGES)
        guid_bytes = guid_obj.bytes_le

        sid_bytes = bytes([1, 1]) + b"\x00\x00\x00\x00\x00\x05" + struct.pack("<I", 21)

        ace_data = struct.pack("<I", 0x100)  # access mask
        ace_data += struct.pack("<I", 0x01)  # object flags: ACE_OBJECT_TYPE_PRESENT
        ace_data += guid_bytes  # object type GUID
        ace_data += sid_bytes

        ace_size = 4 + len(ace_data)
        ace_header = struct.pack("<BBH", 0x05, 0x00, ace_size)  # type=5 (OBJECT), flags=0
        ace = ace_header + ace_data

        dacl = struct.pack("<BBH", 2, 0, 8 + len(ace))
        dacl += struct.pack("<HH", 1, 0)
        dacl += ace

        sd = bytearray(20)
        sd[0] = 1
        struct.pack_into("<H", sd, 2, 0x8004)
        struct.pack_into("<I", sd, 16, 20)
        sd = bytes(sd) + dacl

        result = self.auditor._parse_security_descriptor(sd)
        assert len(result) == 1
        assert result[0]["ace_type"] == "ACCESS_ALLOWED_OBJECT"
        assert result[0]["object_type"] == GUID_DS_REPLICATION_GET_CHANGES


class TestDCSyncRight:
    """Tests for DCSyncRight model."""

    def test_to_dict(self):
        right = DCSyncRight(
            trustee_sid="S-1-5-21-123-456-789-1001",
            trustee_dn="CN=test,DC=corp,DC=local",
            trustee_name="test",
            right_type=RightType.DS_REPLICATION_GET_CHANGES,
            ace_type="ACCESS_ALLOWED_OBJECT",
            inherited=False,
            object_dn="DC=corp,DC=local",
        )
        d = right.to_dict()
        assert d["trustee_sid"] == "S-1-5-21-123-456-789-1001"
        assert d["right_type"] == "DS-Replication-Get-Changes"
        assert d["inherited"] is False

    def test_inherited_right(self):
        right = DCSyncRight(
            trustee_sid="S-1-5-21-123-456-789-1001",
            trustee_dn="CN=test,DC=corp,DC=local",
            trustee_name="test",
            right_type=RightType.DS_REPLICATION_GET_CHANGES_ALL,
            ace_type="ACCESS_ALLOWED_OBJECT",
            inherited=True,
            inheritance_source="DC=parent,DC=local",
        )
        assert right.inherited is True
        assert right.inheritance_source == "DC=parent,DC=local"


class TestComputeRiskScore:
    """Tests for the _compute_risk_score method."""

    def setup_method(self):
        self.auditor = DCSyncAuditor(
            server="dc01.corp.local",
            domain="corp.local",
        )

    def test_all_legitimate(self):
        accounts = [
            DCSyncAccount(
                distinguished_name=f"CN=DC0{i},DC=corp,DC=local",
                sam_account_name=f"DC0{i}$",
                sid=f"S-1-5-21-123-456-789-{1000+i}",
                account_type=AccountType.DOMAIN_CONTROLLER,
                risk_level=RiskLevel.LEGITIMATE,
                has_both_rights=True,
            )
            for i in range(3)
        ]
        risk = self.auditor._compute_risk_score(accounts)
        assert risk.overall_score == 0.0
        assert risk.legitimate_count == 3

    def test_mixed_accounts(self):
        accounts = [
            DCSyncAccount(
                distinguished_name="CN=DC01,DC=corp,DC=local",
                sam_account_name="DC01$",
                sid="S-1-5-21-123-456-789-1000",
                account_type=AccountType.DOMAIN_CONTROLLER,
                risk_level=RiskLevel.LEGITIMATE,
                has_both_rights=True,
            ),
            DCSyncAccount(
                distinguished_name="CN=hacker,DC=corp,DC=local",
                sam_account_name="hacker",
                sid="S-1-5-21-123-456-789-5555",
                account_type=AccountType.USER_ACCOUNT,
                risk_level=RiskLevel.CRITICAL,
                has_both_rights=True,
                is_enabled=True,
            ),
        ]
        risk = self.auditor._compute_risk_score(accounts)
        assert risk.overall_score > 0
        assert risk.critical_count == 1
        assert risk.non_dc_with_both_rights == 1

    def test_disabled_account_counted(self):
        accounts = [
            DCSyncAccount(
                distinguished_name="CN=old,DC=corp,DC=local",
                sam_account_name="old_svc",
                sid="S-1-5-21-123-456-789-2000",
                account_type=AccountType.SERVICE_ACCOUNT,
                risk_level=RiskLevel.HIGH,
                is_enabled=False,
            ),
        ]
        risk = self.auditor._compute_risk_score(accounts)
        assert risk.disabled_with_rights == 1

    def test_stale_account_counted(self):
        accounts = [
            DCSyncAccount(
                distinguished_name="CN=stale,DC=corp,DC=local",
                sam_account_name="stale_svc",
                sid="S-1-5-21-123-456-789-3000",
                account_type=AccountType.SERVICE_ACCOUNT,
                risk_level=RiskLevel.HIGH,
                password_last_set=datetime.utcnow() - timedelta(days=400),
            ),
        ]
        risk = self.auditor._compute_risk_score(accounts)
        assert risk.stale_accounts_with_rights == 1
