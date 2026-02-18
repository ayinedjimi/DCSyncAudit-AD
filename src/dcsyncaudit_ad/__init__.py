"""
DCSyncAudit-AD - Active Directory DCSync Rights Auditor
========================================================

A defensive security auditing tool that identifies accounts and groups
with AD replication rights (DCSync) and classifies them as legitimate
or suspicious. This tool performs READ-ONLY LDAP queries and does NOT
perform any replication or exploitation.

DISCLAIMER: For authorized security auditing only.
Unauthorized use is strictly prohibited.

Author: Ayi NEDJIMI
License: MIT
"""

__version__ = "1.0.0"
__author__ = "Ayi NEDJIMI"
__email__ = "contact@ayinedjimi-consultants.fr"
__license__ = "MIT"

from .models import (
    DCSyncRight,
    DCSyncAccount,
    AuditResult,
    BaselineEntry,
    DetectionRule,
    HardeningRecommendation,
    RiskScore,
    ReportConfig,
)

__all__ = [
    "DCSyncRight",
    "DCSyncAccount",
    "AuditResult",
    "BaselineEntry",
    "DetectionRule",
    "HardeningRecommendation",
    "RiskScore",
    "ReportConfig",
]
