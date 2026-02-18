"""
DCSyncAudit-AD - Continuous Monitoring for DCSync Rights
=========================================================

Provides baseline management and continuous monitoring of DCSync
replication rights. Detects new accounts gaining replication rights,
analyzes Windows Event Logs for replication activity (Event ID 4662
and 5136), and generates detection rules in Sigma, KQL, and SPL formats.

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import json
import logging
import os
import time
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Set, Any

from .models import (
    AuditResult,
    BaselineEntry,
    DCSyncAccount,
    DetectionRule,
    RiskLevel,
    AccountType,
)
from .auditor import DCSyncAuditor

logger = logging.getLogger("dcsyncaudit_ad.monitor")

# Event IDs related to DCSync activity
EVENT_ID_DIRECTORY_SERVICE_ACCESS = 4662
EVENT_ID_DIRECTORY_SERVICE_CHANGES = 5136
EVENT_ID_REPLICATION_DESTINATION = 4929
EVENT_ID_REPLICATION_SOURCE = 4930

# GUIDs for replication rights in event logs
REPL_GET_CHANGES_GUID_EVENTLOG = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"
REPL_GET_CHANGES_ALL_GUID_EVENTLOG = "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"


class BaselineManager:
    """
    Manages the baseline of approved DCSync right holders.

    The baseline is a JSON file that records which accounts are approved
    to hold DCSync rights. It is used for comparison during monitoring
    to detect unauthorized changes.
    """

    def __init__(self, baseline_path: str = "dcsync_baseline.json"):
        """
        Initialize the baseline manager.

        Args:
            baseline_path: Path to the baseline JSON file.
        """
        self.baseline_path = baseline_path
        self.entries: List[BaselineEntry] = []

    def load(self) -> bool:
        """Load baseline from file. Returns True if successful."""
        if not os.path.exists(self.baseline_path):
            logger.warning("Baseline file not found: %s", self.baseline_path)
            return False

        try:
            with open(self.baseline_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)

            self.entries = []
            for item in data.get("entries", []):
                entry = BaselineEntry(
                    sam_account_name=item["sam_account_name"],
                    sid=item["sid"],
                    distinguished_name=item["distinguished_name"],
                    account_type=AccountType(item["account_type"]),
                    rights=item["rights"],
                    approved=item.get("approved", True),
                    approved_by=item.get("approved_by"),
                    approved_date=(
                        datetime.fromisoformat(item["approved_date"])
                        if item.get("approved_date")
                        else None
                    ),
                    notes=item.get("notes"),
                )
                self.entries.append(entry)

            logger.info("Loaded %d baseline entries from %s", len(self.entries), self.baseline_path)
            return True

        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            logger.error("Error loading baseline: %s", exc)
            return False

    def save(self) -> bool:
        """Save baseline to file. Returns True if successful."""
        try:
            data = {
                "version": "1.0",
                "generated": datetime.utcnow().isoformat(),
                "generator": "DCSyncAudit-AD",
                "entries": [entry.to_dict() for entry in self.entries],
            }
            with open(self.baseline_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, default=str)

            logger.info("Saved %d baseline entries to %s", len(self.entries), self.baseline_path)
            return True

        except (IOError, OSError) as exc:
            logger.error("Error saving baseline: %s", exc)
            return False

    def create_from_audit(
        self,
        audit_result: AuditResult,
        approved_by: str = "auto",
    ) -> int:
        """
        Create a baseline from audit results.

        Only accounts classified as legitimate are automatically approved.
        Other accounts are included but marked as not approved for review.

        Args:
            audit_result: The audit result to create baseline from.
            approved_by: Name of the person approving the baseline.

        Returns:
            Number of entries created.
        """
        self.entries = []
        now = datetime.utcnow()

        for account in audit_result.accounts:
            rights = []
            if account.has_get_changes:
                rights.append("DS-Replication-Get-Changes")
            if account.has_get_changes_all:
                rights.append("DS-Replication-Get-Changes-All")

            is_approved = account.risk_level == RiskLevel.LEGITIMATE
            entry = BaselineEntry(
                sam_account_name=account.sam_account_name,
                sid=account.sid,
                distinguished_name=account.distinguished_name,
                account_type=account.account_type,
                rights=rights,
                approved=is_approved,
                approved_by=approved_by if is_approved else None,
                approved_date=now if is_approved else None,
                notes=(
                    "Auto-approved as legitimate"
                    if is_approved
                    else f"Requires manual review (risk: {account.risk_level.value})"
                ),
            )
            self.entries.append(entry)

        return len(self.entries)

    def get_approved_sids(self) -> Set[str]:
        """Return set of SIDs that are approved in the baseline."""
        return {entry.sid for entry in self.entries if entry.approved}

    def get_all_sids(self) -> Set[str]:
        """Return set of all SIDs in the baseline."""
        return {entry.sid for entry in self.entries}

    def find_by_sid(self, sid: str) -> Optional[BaselineEntry]:
        """Find a baseline entry by SID."""
        for entry in self.entries:
            if entry.sid == sid:
                return entry
        return None

    def approve_entry(self, sid: str, approved_by: str, notes: Optional[str] = None) -> bool:
        """Approve a baseline entry by SID."""
        entry = self.find_by_sid(sid)
        if entry:
            entry.approved = True
            entry.approved_by = approved_by
            entry.approved_date = datetime.utcnow()
            if notes:
                entry.notes = notes
            return True
        return False

    def revoke_entry(self, sid: str, notes: Optional[str] = None) -> bool:
        """Revoke approval for a baseline entry by SID."""
        entry = self.find_by_sid(sid)
        if entry:
            entry.approved = False
            if notes:
                entry.notes = notes
            return True
        return False


class DCSyncMonitor:
    """
    Continuous monitoring for DCSync rights changes.

    Compares current state against a baseline and detects:
    - New accounts with DCSync rights
    - Removed accounts (rights revoked)
    - Changes in existing rights
    - Unapproved accounts retaining rights

    Also provides Event Log analysis guidance and detection rule generation.
    """

    def __init__(
        self,
        auditor: DCSyncAuditor,
        baseline_manager: BaselineManager,
    ):
        """
        Initialize the monitor.

        Args:
            auditor: DCSyncAuditor instance for performing audits.
            baseline_manager: BaselineManager for baseline comparison.
        """
        self.auditor = auditor
        self.baseline = baseline_manager
        self.alerts: List[Dict[str, Any]] = []

    def compare_with_baseline(self, audit_result: AuditResult) -> Dict[str, Any]:
        """
        Compare audit results with the baseline to detect changes.

        Returns a dictionary containing:
        - new_accounts: Accounts not in baseline
        - removed_accounts: Baseline accounts no longer holding rights
        - unapproved: Accounts in baseline but not approved
        - changed: Accounts with changed rights
        """
        current_sids = {account.sid for account in audit_result.accounts}
        baseline_sids = self.baseline.get_all_sids()
        approved_sids = self.baseline.get_approved_sids()

        new_sids = current_sids - baseline_sids
        removed_sids = baseline_sids - current_sids
        continuing_sids = current_sids & baseline_sids

        comparison = {
            "timestamp": datetime.utcnow().isoformat(),
            "domain": audit_result.domain,
            "new_accounts": [],
            "removed_accounts": [],
            "unapproved": [],
            "changed": [],
            "summary": {
                "total_current": len(current_sids),
                "total_baseline": len(baseline_sids),
                "new_count": len(new_sids),
                "removed_count": len(removed_sids),
            },
        }

        for account in audit_result.accounts:
            if account.sid in new_sids:
                alert = {
                    "type": "NEW_DCSYNC_ACCOUNT",
                    "severity": "critical" if account.risk_level in (
                        RiskLevel.CRITICAL, RiskLevel.HIGH
                    ) else "high",
                    "account": account.to_dict(),
                    "message": (
                        f"New account '{account.sam_account_name}' detected with DCSync rights "
                        f"(Risk: {account.risk_level.value})"
                    ),
                }
                comparison["new_accounts"].append(alert)
                self.alerts.append(alert)

            if account.sid in continuing_sids and account.sid not in approved_sids:
                alert = {
                    "type": "UNAPPROVED_DCSYNC_ACCOUNT",
                    "severity": "high",
                    "account": account.to_dict(),
                    "message": (
                        f"Account '{account.sam_account_name}' holds DCSync rights "
                        f"but is not approved in baseline"
                    ),
                }
                comparison["unapproved"].append(alert)
                self.alerts.append(alert)

            if account.sid in continuing_sids:
                baseline_entry = self.baseline.find_by_sid(account.sid)
                if baseline_entry:
                    current_rights = set()
                    if account.has_get_changes:
                        current_rights.add("DS-Replication-Get-Changes")
                    if account.has_get_changes_all:
                        current_rights.add("DS-Replication-Get-Changes-All")
                    baseline_rights = set(baseline_entry.rights)

                    if current_rights != baseline_rights:
                        added_rights = current_rights - baseline_rights
                        removed_rights_set = baseline_rights - current_rights
                        alert = {
                            "type": "CHANGED_DCSYNC_RIGHTS",
                            "severity": "high" if added_rights else "medium",
                            "account": account.to_dict(),
                            "added_rights": list(added_rights),
                            "removed_rights": list(removed_rights_set),
                            "message": (
                                f"Account '{account.sam_account_name}' rights changed: "
                                f"added={list(added_rights)}, removed={list(removed_rights_set)}"
                            ),
                        }
                        comparison["changed"].append(alert)
                        self.alerts.append(alert)

        for sid in removed_sids:
            entry = self.baseline.find_by_sid(sid)
            if entry:
                comparison["removed_accounts"].append({
                    "type": "REMOVED_DCSYNC_ACCOUNT",
                    "severity": "info",
                    "sam_account_name": entry.sam_account_name,
                    "sid": entry.sid,
                    "message": (
                        f"Account '{entry.sam_account_name}' no longer holds DCSync rights"
                    ),
                })

        return comparison

    def get_event_log_queries(self) -> Dict[str, str]:
        """
        Generate Windows Event Log queries for detecting DCSync activity.

        Returns queries for detecting:
        - Event ID 4662: Directory service access with replication GUIDs
        - Event ID 5136: Directory service object modifications
        """
        queries = {}

        queries["eventlog_xml_4662_replication"] = """
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=4662)]]
      and
      *[EventData[
        (Data[@Name='Properties'] and
         (Data='*{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}*'
          or Data='*{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}*'))
      ]]
    </Select>
  </Query>
</QueryList>
""".strip()

        queries["eventlog_xml_5136_acl_change"] = """
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=5136)]]
      and
      *[EventData[
        Data[@Name='AttributeLDAPDisplayName']='nTSecurityDescriptor'
        and Data[@Name='ObjectClass']='domainDNS'
      ]]
    </Select>
  </Query>
</QueryList>
""".strip()

        queries["powershell_4662_query"] = """
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4662
} | Where-Object {
    $_.Message -match '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' -or
    $_.Message -match '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
} | Select-Object TimeCreated, @{N='Account';E={$_.Properties[1].Value}},
    @{N='ObjectType';E={$_.Properties[8].Value}},
    @{N='AccessMask';E={$_.Properties[9].Value}}
""".strip()

        queries["powershell_5136_query"] = """
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 5136
} | Where-Object {
    $_.Properties[8].Value -eq 'nTSecurityDescriptor' -and
    $_.Properties[6].Value -eq 'domainDNS'
} | Select-Object TimeCreated, @{N='Subject';E={$_.Properties[3].Value}},
    @{N='ObjectDN';E={$_.Properties[5].Value}},
    @{N='Attribute';E={$_.Properties[8].Value}}
""".strip()

        return queries

    def generate_sigma_rules(self) -> List[DetectionRule]:
        """Generate Sigma detection rules for DCSync monitoring."""
        rules = []

        rules.append(DetectionRule(
            rule_id="dcsync-audit-001",
            name="DCSync Activity Detected via Directory Service Access",
            description=(
                "Detects potential DCSync activity by monitoring Event ID 4662 "
                "for directory service access requests matching replication GUIDs. "
                "This indicates an account is requesting replication of AD data."
            ),
            format_type="sigma",
            rule_content="""
title: DCSync Activity Detected
id: a]dcsync-audit-001
status: stable
level: critical
description: >
    Detects potential DCSync attack by monitoring directory service access
    events (4662) for replication GUID access. A non-DC account requesting
    replication rights may indicate credential theft via DCSync.
references:
    - https://attack.mitre.org/techniques/T1003/006/
author: Ayi NEDJIMI - DCSyncAudit-AD
date: 2025/01/15
tags:
    - attack.credential_access
    - attack.t1003.006
logsource:
    product: windows
    service: security
detection:
    selection_eventid:
        EventID: 4662
    selection_guid:
        Properties|contains:
            - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    filter_dc:
        SubjectUserName|endswith: '$'
        SubjectUserName|contains: 'DC'
    condition: selection_eventid and selection_guid and not filter_dc
falsepositives:
    - Legitimate domain controller replication
    - Azure AD Connect synchronization accounts
    - Authorized security testing
level: critical
""".strip(),
            severity="critical",
            mitre_technique="T1003.006",
            tags=["dcsync", "credential_access", "replication"],
        ))

        rules.append(DetectionRule(
            rule_id="dcsync-audit-002",
            name="DCSync ACL Modification on Domain Object",
            description=(
                "Detects modifications to the security descriptor of the domain "
                "object, which could indicate an attacker adding replication rights "
                "to a compromised account."
            ),
            format_type="sigma",
            rule_content="""
title: DCSync ACL Modification on Domain Object
id: dcsync-audit-002
status: stable
level: high
description: >
    Detects changes to the nTSecurityDescriptor attribute on the domain
    object (domainDNS). This may indicate an attacker is adding DCSync
    replication rights to a compromised account.
references:
    - https://attack.mitre.org/techniques/T1003/006/
author: Ayi NEDJIMI - DCSyncAudit-AD
date: 2025/01/15
tags:
    - attack.credential_access
    - attack.t1003.006
    - attack.persistence
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 5136
        AttributeLDAPDisplayName: 'nTSecurityDescriptor'
        ObjectClass: 'domainDNS'
    condition: selection
falsepositives:
    - Legitimate administrative changes to domain ACLs
    - Group Policy modifications
level: high
""".strip(),
            severity="high",
            mitre_technique="T1003.006",
            tags=["dcsync", "acl_modification", "persistence"],
        ))

        rules.append(DetectionRule(
            rule_id="dcsync-audit-003",
            name="Non-DC Account Performing Replication",
            description=(
                "Detects non-domain controller accounts performing directory "
                "replication, which is a strong indicator of DCSync attack."
            ),
            format_type="sigma",
            rule_content="""
title: Non-DC Account Performing Replication
id: dcsync-audit-003
status: stable
level: critical
description: >
    Detects non-domain controller accounts accessing directory replication
    rights. Legitimate replication should only occur between DCs. A standard
    user or service account performing replication is highly suspicious.
references:
    - https://attack.mitre.org/techniques/T1003/006/
author: Ayi NEDJIMI - DCSyncAudit-AD
date: 2025/01/15
tags:
    - attack.credential_access
    - attack.t1003.006
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4662
        AccessMask: '0x100'
        Properties|contains:
            - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
    filter_machine_accounts:
        SubjectUserName|endswith: '$'
    filter_known_services:
        SubjectUserName:
            - 'MSOL_*'
            - 'AAD_*'
    condition: selection and not (filter_machine_accounts or filter_known_services)
falsepositives:
    - Azure AD Connect service accounts
    - Third-party synchronization tools
level: critical
""".strip(),
            severity="critical",
            mitre_technique="T1003.006",
            tags=["dcsync", "credential_access", "non_dc_replication"],
        ))

        return rules

    def generate_kql_queries(self) -> List[DetectionRule]:
        """Generate KQL (Kusto Query Language) queries for Azure Sentinel."""
        rules = []

        rules.append(DetectionRule(
            rule_id="dcsync-kql-001",
            name="DCSync Activity Detection - Azure Sentinel",
            description=(
                "KQL query for Azure Sentinel to detect DCSync activity "
                "by monitoring security events with replication GUIDs."
            ),
            format_type="kql",
            rule_content="""
// DCSync Activity Detection for Azure Sentinel
// Author: Ayi NEDJIMI - DCSyncAudit-AD
// MITRE ATT&CK: T1003.006 - OS Credential Dumping: DCSync
SecurityEvent
| where EventID == 4662
| where ObjectType contains "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    or ObjectType contains "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
| where SubjectUserName !endswith "$"
| where SubjectUserName !startswith "MSOL_"
| where SubjectUserName !startswith "AAD_"
| project TimeGenerated, Computer, SubjectAccount, SubjectUserName,
          SubjectDomainName, ObjectType, AccessMask, ObjectName
| extend AccountCustomEntity = SubjectAccount
| extend HostCustomEntity = Computer
| sort by TimeGenerated desc
""".strip(),
            severity="critical",
            mitre_technique="T1003.006",
            tags=["azure_sentinel", "kql", "dcsync"],
        ))

        rules.append(DetectionRule(
            rule_id="dcsync-kql-002",
            name="Domain ACL Modification Detection - Azure Sentinel",
            description=(
                "KQL query for Azure Sentinel to detect modifications to "
                "the domain object's security descriptor."
            ),
            format_type="kql",
            rule_content="""
// Domain Object ACL Modification Detection for Azure Sentinel
// Author: Ayi NEDJIMI - DCSyncAudit-AD
// Detects modifications to domain NC security descriptor
SecurityEvent
| where EventID == 5136
| where ObjectClass == "domainDNS"
| where AttributeLDAPDisplayName == "nTSecurityDescriptor"
| project TimeGenerated, Computer, SubjectAccount, SubjectUserName,
          ObjectDN, AttributeLDAPDisplayName, OperationType
| extend AccountCustomEntity = SubjectAccount
| extend HostCustomEntity = Computer
| sort by TimeGenerated desc
""".strip(),
            severity="high",
            mitre_technique="T1003.006",
            tags=["azure_sentinel", "kql", "acl_modification"],
        ))

        rules.append(DetectionRule(
            rule_id="dcsync-kql-003",
            name="New DCSync Rights Assignment - Azure Sentinel",
            description=(
                "KQL query for Azure Sentinel to detect when new replication "
                "rights are assigned to accounts on the domain object."
            ),
            format_type="kql",
            rule_content="""
// New DCSync Rights Assignment Detection for Azure Sentinel
// Author: Ayi NEDJIMI - DCSyncAudit-AD
// Correlates ACL changes with subsequent replication access
let acl_changes = SecurityEvent
| where EventID == 5136
| where ObjectClass == "domainDNS"
| where AttributeLDAPDisplayName == "nTSecurityDescriptor"
| project ACLChangeTime = TimeGenerated, ChangedBy = SubjectAccount, ObjectDN;
let replication_access = SecurityEvent
| where EventID == 4662
| where ObjectType contains "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    or ObjectType contains "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
| where SubjectUserName !endswith "$"
| project ReplicationTime = TimeGenerated, ReplicationAccount = SubjectAccount;
acl_changes
| join kind=inner (replication_access) on $left.ChangedBy == $right.ReplicationAccount
| where ReplicationTime between (ACLChangeTime .. (ACLChangeTime + 1h))
| project ACLChangeTime, ReplicationTime, Account = ChangedBy, ObjectDN
| sort by ACLChangeTime desc
""".strip(),
            severity="critical",
            mitre_technique="T1003.006",
            tags=["azure_sentinel", "kql", "correlation", "dcsync"],
        ))

        return rules

    def generate_splunk_queries(self) -> List[DetectionRule]:
        """Generate Splunk SPL queries for DCSync monitoring."""
        rules = []

        rules.append(DetectionRule(
            rule_id="dcsync-spl-001",
            name="DCSync Activity Detection - Splunk",
            description=(
                "Splunk SPL query to detect DCSync activity by monitoring "
                "Windows Security event 4662 with replication GUIDs."
            ),
            format_type="spl",
            rule_content="""
`comment("DCSync Activity Detection for Splunk")`
`comment("Author: Ayi NEDJIMI - DCSyncAudit-AD")`
`comment("MITRE ATT&CK: T1003.006")`
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4662
    (Properties="*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*"
     OR Properties="*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*")
    NOT SubjectUserName="*$"
    NOT SubjectUserName="MSOL_*"
    NOT SubjectUserName="AAD_*"
| eval risk_score=case(
    match(SubjectUserName, "admin"), 90,
    match(SubjectUserName, "svc"), 80,
    1==1, 95)
| table _time, host, SubjectUserName, SubjectDomainName,
        ObjectType, AccessMask, Properties, risk_score
| sort - _time
""".strip(),
            severity="critical",
            mitre_technique="T1003.006",
            tags=["splunk", "spl", "dcsync"],
        ))

        rules.append(DetectionRule(
            rule_id="dcsync-spl-002",
            name="Domain ACL Modification Detection - Splunk",
            description=(
                "Splunk SPL query to detect modifications to the domain "
                "object's nTSecurityDescriptor attribute."
            ),
            format_type="spl",
            rule_content="""
`comment("Domain ACL Modification Detection for Splunk")`
`comment("Author: Ayi NEDJIMI - DCSyncAudit-AD")`
index=wineventlog sourcetype="WinEventLog:Security" EventCode=5136
    ObjectClass="domainDNS"
    AttributeLDAPDisplayName="nTSecurityDescriptor"
| eval change_type=case(
    OperationType=="%%14674", "Value Added",
    OperationType=="%%14675", "Value Deleted",
    1==1, OperationType)
| table _time, host, SubjectUserName, ObjectDN,
        AttributeLDAPDisplayName, change_type
| sort - _time
""".strip(),
            severity="high",
            mitre_technique="T1003.006",
            tags=["splunk", "spl", "acl_modification"],
        ))

        rules.append(DetectionRule(
            rule_id="dcsync-spl-003",
            name="DCSync Rights Escalation Correlation - Splunk",
            description=(
                "Splunk SPL correlation query that detects when an ACL change "
                "on the domain object is followed by replication access."
            ),
            format_type="spl",
            rule_content="""
`comment("DCSync Rights Escalation Correlation for Splunk")`
`comment("Author: Ayi NEDJIMI - DCSyncAudit-AD")`
index=wineventlog sourcetype="WinEventLog:Security"
    (EventCode=5136 ObjectClass="domainDNS"
     AttributeLDAPDisplayName="nTSecurityDescriptor")
    OR (EventCode=4662
        (Properties="*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*"
         OR Properties="*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*")
        NOT SubjectUserName="*$")
| eval event_type=case(
    EventCode==5136, "ACL_CHANGE",
    EventCode==4662, "REPLICATION_ACCESS")
| stats earliest(_time) as first_seen, latest(_time) as last_seen,
        values(event_type) as event_types, count by SubjectUserName
| where mvcount(event_types) > 1
| eval time_window=last_seen - first_seen
| where time_window < 3600
| table SubjectUserName, first_seen, last_seen, time_window,
        event_types, count
| sort - count
""".strip(),
            severity="critical",
            mitre_technique="T1003.006",
            tags=["splunk", "spl", "correlation", "dcsync"],
        ))

        return rules

    def generate_all_detection_rules(self) -> List[DetectionRule]:
        """Generate all detection rules across all formats."""
        all_rules = []
        all_rules.extend(self.generate_sigma_rules())
        all_rules.extend(self.generate_kql_queries())
        all_rules.extend(self.generate_splunk_queries())
        return all_rules

    def export_detection_rules(self, output_dir: str = "detection_rules") -> Dict[str, str]:
        """
        Export all detection rules to files organized by format.

        Args:
            output_dir: Directory to save detection rule files.

        Returns:
            Dictionary mapping rule IDs to file paths.
        """
        os.makedirs(output_dir, exist_ok=True)
        exported = {}

        for subdir in ["sigma", "kql", "spl"]:
            os.makedirs(os.path.join(output_dir, subdir), exist_ok=True)

        for rule in self.generate_all_detection_rules():
            ext_map = {"sigma": "yml", "kql": "kql", "spl": "spl"}
            ext = ext_map.get(rule.format_type, "txt")
            filename = f"{rule.rule_id}.{ext}"
            filepath = os.path.join(output_dir, rule.format_type, filename)

            try:
                with open(filepath, "w", encoding="utf-8") as fh:
                    fh.write(f"# {rule.name}\n")
                    fh.write(f"# {rule.description}\n")
                    fh.write(f"# MITRE ATT&CK: {rule.mitre_technique}\n")
                    fh.write(f"# Severity: {rule.severity}\n\n")
                    fh.write(rule.rule_content)
                    fh.write("\n")
                exported[rule.rule_id] = filepath
            except IOError as exc:
                logger.error("Error exporting rule %s: %s", rule.rule_id, exc)

        summary_path = os.path.join(output_dir, "rules_summary.json")
        try:
            summary = {
                "generated": datetime.utcnow().isoformat(),
                "generator": "DCSyncAudit-AD",
                "total_rules": len(exported),
                "rules": [rule.to_dict() for rule in self.generate_all_detection_rules()],
            }
            with open(summary_path, "w", encoding="utf-8") as fh:
                json.dump(summary, fh, indent=2)
        except IOError as exc:
            logger.error("Error writing rules summary: %s", exc)

        return exported

    def run_monitoring_cycle(self) -> Dict[str, Any]:
        """
        Run a single monitoring cycle: audit and compare with baseline.

        Returns the comparison results including any alerts.
        """
        logger.info("Starting monitoring cycle")
        start_time = time.time()

        audit_result = self.auditor.audit()

        comparison = self.compare_with_baseline(audit_result)

        comparison["cycle_duration_seconds"] = time.time() - start_time
        comparison["audit_risk_score"] = audit_result.risk_score.overall_score

        if comparison["new_accounts"]:
            logger.warning(
                "ALERT: %d new account(s) with DCSync rights detected!",
                len(comparison["new_accounts"]),
            )
        if comparison["unapproved"]:
            logger.warning(
                "ALERT: %d unapproved account(s) retaining DCSync rights!",
                len(comparison["unapproved"]),
            )

        return comparison

    def get_monitoring_summary(self) -> Dict[str, Any]:
        """Get a summary of all monitoring alerts."""
        critical_alerts = [a for a in self.alerts if a.get("severity") == "critical"]
        high_alerts = [a for a in self.alerts if a.get("severity") == "high"]
        medium_alerts = [a for a in self.alerts if a.get("severity") == "medium"]

        return {
            "total_alerts": len(self.alerts),
            "critical": len(critical_alerts),
            "high": len(high_alerts),
            "medium": len(medium_alerts),
            "alerts": self.alerts,
        }
