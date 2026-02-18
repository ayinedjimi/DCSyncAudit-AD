"""
DCSyncAudit-AD - Data Models
==============================

Defines all data structures used throughout the DCSyncAudit-AD tool
for representing DCSync rights, audit results, baselines, detection
rules, and hardening recommendations.

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import List, Optional, Dict, Any


class RiskLevel(Enum):
    """Risk classification levels for DCSync right holders."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    LEGITIMATE = "legitimate"


class AccountType(Enum):
    """Classification of account types holding DCSync rights."""
    DOMAIN_CONTROLLER = "domain_controller"
    DOMAIN_ADMIN = "domain_admin"
    ENTERPRISE_ADMIN = "enterprise_admin"
    SERVICE_ACCOUNT = "service_account"
    USER_ACCOUNT = "user_account"
    CUSTOM_GROUP = "custom_group"
    COMPUTER_ACCOUNT = "computer_account"
    UNKNOWN = "unknown"


class RightType(Enum):
    """Types of replication rights in Active Directory."""
    DS_REPLICATION_GET_CHANGES = "DS-Replication-Get-Changes"
    DS_REPLICATION_GET_CHANGES_ALL = "DS-Replication-Get-Changes-All"
    DS_REPLICATION_GET_CHANGES_FILTERED = "DS-Replication-Get-Changes-In-Filtered-Set"
    BOTH_REQUIRED = "Both-Get-Changes-And-All"


class ComplianceFramework(Enum):
    """Supported compliance frameworks."""
    CIS = "CIS Benchmark"
    ANSSI = "ANSSI Recommendations"
    MITRE = "MITRE ATT&CK"
    NIST = "NIST 800-53"


@dataclass
class DCSyncRight:
    """Represents a single DCSync-related right (ACE) on the domain NC."""
    trustee_sid: str
    trustee_dn: str
    trustee_name: str
    right_type: RightType
    ace_type: str
    inherited: bool
    inheritance_source: Optional[str] = None
    object_dn: str = ""
    raw_ace: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "trustee_sid": self.trustee_sid,
            "trustee_dn": self.trustee_dn,
            "trustee_name": self.trustee_name,
            "right_type": self.right_type.value,
            "ace_type": self.ace_type,
            "inherited": self.inherited,
            "inheritance_source": self.inheritance_source,
            "object_dn": self.object_dn,
        }
        return result


@dataclass
class DCSyncAccount:
    """Represents an account or group that holds DCSync rights."""
    distinguished_name: str
    sam_account_name: str
    sid: str
    account_type: AccountType
    risk_level: RiskLevel
    rights: List[DCSyncRight] = field(default_factory=list)
    has_get_changes: bool = False
    has_get_changes_all: bool = False
    has_both_rights: bool = False
    nested_via: Optional[List[str]] = None
    member_of: List[str] = field(default_factory=list)
    is_enabled: bool = True
    last_logon: Optional[datetime] = None
    password_last_set: Optional[datetime] = None
    admin_sd_holder_protected: bool = False
    description: Optional[str] = None
    when_created: Optional[datetime] = None
    notes: List[str] = field(default_factory=list)

    @property
    def can_dcsync(self) -> bool:
        """An account can perform DCSync if it has both required rights."""
        return self.has_get_changes and self.has_get_changes_all

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "distinguished_name": self.distinguished_name,
            "sam_account_name": self.sam_account_name,
            "sid": self.sid,
            "account_type": self.account_type.value,
            "risk_level": self.risk_level.value,
            "has_get_changes": self.has_get_changes,
            "has_get_changes_all": self.has_get_changes_all,
            "has_both_rights": self.has_both_rights,
            "can_dcsync": self.can_dcsync,
            "nested_via": self.nested_via,
            "member_of": self.member_of,
            "is_enabled": self.is_enabled,
            "last_logon": self.last_logon.isoformat() if self.last_logon else None,
            "password_last_set": self.password_last_set.isoformat() if self.password_last_set else None,
            "admin_sd_holder_protected": self.admin_sd_holder_protected,
            "description": self.description,
            "when_created": self.when_created.isoformat() if self.when_created else None,
            "notes": self.notes,
            "rights": [r.to_dict() for r in self.rights],
        }
        return result


@dataclass
class RiskScore:
    """Risk scoring for DCSync audit findings."""
    overall_score: float = 0.0
    max_score: float = 100.0
    total_dcsync_accounts: int = 0
    legitimate_count: int = 0
    suspicious_count: int = 0
    critical_count: int = 0
    non_dc_with_both_rights: int = 0
    disabled_with_rights: int = 0
    stale_accounts_with_rights: int = 0
    nested_group_paths: int = 0
    breakdown: Dict[str, float] = field(default_factory=dict)

    def compute(self) -> float:
        """Compute the overall risk score based on findings."""
        score = 0.0
        if self.suspicious_count > 0:
            score += min(30.0, self.suspicious_count * 10.0)
        if self.critical_count > 0:
            score += min(40.0, self.critical_count * 20.0)
        if self.non_dc_with_both_rights > 0:
            score += min(15.0, self.non_dc_with_both_rights * 5.0)
        if self.disabled_with_rights > 0:
            score += min(5.0, self.disabled_with_rights * 2.5)
        if self.stale_accounts_with_rights > 0:
            score += min(5.0, self.stale_accounts_with_rights * 2.5)
        if self.nested_group_paths > 0:
            score += min(5.0, self.nested_group_paths * 2.5)
        self.overall_score = min(score, self.max_score)
        self.breakdown = {
            "suspicious_accounts": min(30.0, self.suspicious_count * 10.0),
            "critical_accounts": min(40.0, self.critical_count * 20.0),
            "non_dc_both_rights": min(15.0, self.non_dc_with_both_rights * 5.0),
            "disabled_with_rights": min(5.0, self.disabled_with_rights * 2.5),
            "stale_with_rights": min(5.0, self.stale_accounts_with_rights * 2.5),
            "nested_groups": min(5.0, self.nested_group_paths * 2.5),
        }
        return self.overall_score

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_score": self.overall_score,
            "max_score": self.max_score,
            "total_dcsync_accounts": self.total_dcsync_accounts,
            "legitimate_count": self.legitimate_count,
            "suspicious_count": self.suspicious_count,
            "critical_count": self.critical_count,
            "non_dc_with_both_rights": self.non_dc_with_both_rights,
            "disabled_with_rights": self.disabled_with_rights,
            "stale_accounts_with_rights": self.stale_accounts_with_rights,
            "nested_group_paths": self.nested_group_paths,
            "breakdown": self.breakdown,
        }


@dataclass
class AuditResult:
    """Complete result of a DCSync rights audit."""
    domain: str
    domain_dn: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    accounts: List[DCSyncAccount] = field(default_factory=list)
    risk_score: RiskScore = field(default_factory=RiskScore)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    scan_duration_seconds: float = 0.0
    ldap_queries_count: int = 0

    @property
    def legitimate_accounts(self) -> List[DCSyncAccount]:
        return [a for a in self.accounts if a.risk_level == RiskLevel.LEGITIMATE]

    @property
    def suspicious_accounts(self) -> List[DCSyncAccount]:
        return [a for a in self.accounts if a.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)]

    @property
    def medium_risk_accounts(self) -> List[DCSyncAccount]:
        return [a for a in self.accounts if a.risk_level == RiskLevel.MEDIUM]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "domain_dn": self.domain_dn,
            "timestamp": self.timestamp.isoformat(),
            "accounts": [a.to_dict() for a in self.accounts],
            "risk_score": self.risk_score.to_dict(),
            "errors": self.errors,
            "warnings": self.warnings,
            "scan_duration_seconds": self.scan_duration_seconds,
            "ldap_queries_count": self.ldap_queries_count,
            "summary": {
                "total": len(self.accounts),
                "legitimate": len(self.legitimate_accounts),
                "suspicious": len(self.suspicious_accounts),
                "medium_risk": len(self.medium_risk_accounts),
            },
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)


@dataclass
class BaselineEntry:
    """An entry in the DCSync rights baseline."""
    sam_account_name: str
    sid: str
    distinguished_name: str
    account_type: AccountType
    rights: List[str]
    approved: bool = True
    approved_by: Optional[str] = None
    approved_date: Optional[datetime] = None
    notes: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sam_account_name": self.sam_account_name,
            "sid": self.sid,
            "distinguished_name": self.distinguished_name,
            "account_type": self.account_type.value,
            "rights": self.rights,
            "approved": self.approved,
            "approved_by": self.approved_by,
            "approved_date": self.approved_date.isoformat() if self.approved_date else None,
            "notes": self.notes,
        }


@dataclass
class DetectionRule:
    """A detection rule for monitoring DCSync activity."""
    rule_id: str
    name: str
    description: str
    format_type: str  # sigma, kql, spl
    rule_content: str
    severity: str
    mitre_technique: str = "T1003.006"
    mitre_tactic: str = "Credential Access"
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "format_type": self.format_type,
            "rule_content": self.rule_content,
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "mitre_tactic": self.mitre_tactic,
            "tags": self.tags,
        }


@dataclass
class HardeningRecommendation:
    """A hardening recommendation for DCSync rights."""
    rec_id: str
    title: str
    description: str
    priority: int  # 1=highest
    risk_reduction: float  # estimated risk reduction percentage
    effort: str  # low, medium, high
    category: str
    remediation_steps: List[str] = field(default_factory=list)
    powershell_script: Optional[str] = None
    compliance_refs: List[str] = field(default_factory=list)
    affected_accounts: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rec_id": self.rec_id,
            "title": self.title,
            "description": self.description,
            "priority": self.priority,
            "risk_reduction": self.risk_reduction,
            "effort": self.effort,
            "category": self.category,
            "remediation_steps": self.remediation_steps,
            "powershell_script": self.powershell_script,
            "compliance_refs": self.compliance_refs,
            "affected_accounts": self.affected_accounts,
        }


@dataclass
class ReportConfig:
    """Configuration for report generation."""
    title: str = "DCSyncAudit-AD Report"
    author: str = "Ayi NEDJIMI"
    company: str = ""
    logo_path: Optional[str] = None
    output_format: str = "html"  # html, json, markdown
    output_path: str = "."
    include_raw_aces: bool = False
    include_remediation: bool = True
    include_detection_rules: bool = True
    language: str = "en"  # en, fr

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
