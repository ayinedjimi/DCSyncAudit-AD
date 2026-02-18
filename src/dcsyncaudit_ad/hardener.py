"""
DCSyncAudit-AD - Hardening Recommendations Engine
====================================================

Provides hardening recommendations for DCSync rights management:
- Audit of the replication policy
- Recommendations to reduce accounts with DCSync rights
- PowerShell remediation scripts (to be executed manually)
- Tiering model verification
- CIS/ANSSI compliance checks
- Prioritized remediation plan

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import logging
from datetime import datetime
from typing import List, Optional, Dict, Any

from .models import (
    AuditResult,
    DCSyncAccount,
    HardeningRecommendation,
    RiskLevel,
    AccountType,
    ComplianceFramework,
)

logger = logging.getLogger("dcsyncaudit_ad.hardener")


class DCSyncHardener:
    """
    Generates hardening recommendations based on DCSync audit results.

    Analyzes audit findings and produces prioritized remediation plans
    with PowerShell scripts for manual execution.
    """

    def __init__(self, audit_result: AuditResult):
        """
        Initialize the hardener with audit results.

        Args:
            audit_result: The completed audit result to analyze.
        """
        self.audit_result = audit_result
        self.recommendations: List[HardeningRecommendation] = []

    def analyze(self) -> List[HardeningRecommendation]:
        """
        Perform complete analysis and generate all recommendations.

        Returns a prioritized list of hardening recommendations.
        """
        self.recommendations = []

        self._check_excessive_dcsync_accounts()
        self._check_non_dc_with_both_rights()
        self._check_disabled_accounts_with_rights()
        self._check_stale_accounts()
        self._check_service_accounts()
        self._check_user_accounts()
        self._check_custom_groups()
        self._check_nested_group_paths()
        self._check_admin_sd_holder()
        self._check_tiering_model()
        self._check_cis_compliance()
        self._check_anssi_compliance()
        self._generate_monitoring_recommendations()

        self.recommendations.sort(key=lambda r: (r.priority, -r.risk_reduction))

        return self.recommendations

    def _check_excessive_dcsync_accounts(self) -> None:
        """Check if there are too many accounts with DCSync rights."""
        total = len(self.audit_result.accounts)
        legitimate = len(self.audit_result.legitimate_accounts)
        suspicious = total - legitimate

        if total > 10:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-001",
                title="Excessive Number of DCSync Right Holders",
                description=(
                    f"There are {total} accounts/groups with DCSync rights. "
                    f"Best practice recommends limiting this to Domain Controllers, "
                    f"Domain Admins, and Enterprise Admins only. "
                    f"Currently {suspicious} accounts are not in the default legitimate set."
                ),
                priority=1,
                risk_reduction=30.0,
                effort="medium",
                category="access_control",
                remediation_steps=[
                    "Review all accounts with DCSync rights",
                    "Identify accounts that do not require replication rights",
                    "Remove unnecessary replication ACEs from the domain NC",
                    "Document justification for any non-default accounts that need to retain rights",
                    "Implement monitoring for future ACL changes",
                ],
                powershell_script=self._generate_remove_ace_script(
                    self.audit_result.suspicious_accounts
                ),
                compliance_refs=[
                    "CIS Microsoft Windows Server 2019 Benchmark - 2.3.10",
                    "ANSSI - Recommandations de sécurité relatives à Active Directory - R42",
                    "MITRE ATT&CK T1003.006",
                ],
                affected_accounts=[a.sam_account_name for a in self.audit_result.suspicious_accounts],
            ))

    def _check_non_dc_with_both_rights(self) -> None:
        """Check for non-DC accounts that have both replication rights."""
        non_dc_accounts = [
            a for a in self.audit_result.accounts
            if a.has_both_rights
            and a.account_type != AccountType.DOMAIN_CONTROLLER
            and a.risk_level != RiskLevel.LEGITIMATE
        ]

        if non_dc_accounts:
            for account in non_dc_accounts:
                self.recommendations.append(HardeningRecommendation(
                    rec_id=f"DCSYNC-HARD-002-{account.sam_account_name}",
                    title=f"Non-DC Account with Full DCSync Rights: {account.sam_account_name}",
                    description=(
                        f"Account '{account.sam_account_name}' ({account.account_type.value}) "
                        f"has both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All "
                        f"rights, enabling full DCSync capability. This account is not a Domain "
                        f"Controller and should be reviewed immediately."
                    ),
                    priority=1,
                    risk_reduction=25.0,
                    effort="low",
                    category="critical_rights",
                    remediation_steps=[
                        f"Verify if '{account.sam_account_name}' requires replication rights",
                        "If not required, remove both replication ACEs immediately",
                        "If required (e.g., Azure AD Connect), document the justification",
                        "Add to baseline as approved or remove the rights",
                        "Enable monitoring for this account's activity",
                    ],
                    powershell_script=self._generate_remove_single_ace_script(account),
                    compliance_refs=[
                        "MITRE ATT&CK T1003.006 - DCSync",
                        "CIS - Principle of Least Privilege",
                        "ANSSI R42 - Limiter les droits de réplication",
                    ],
                    affected_accounts=[account.sam_account_name],
                ))

    def _check_disabled_accounts_with_rights(self) -> None:
        """Check for disabled accounts that retain DCSync rights."""
        disabled = [a for a in self.audit_result.accounts if not a.is_enabled]

        if disabled:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-003",
                title="Disabled Accounts Retaining DCSync Rights",
                description=(
                    f"{len(disabled)} disabled account(s) still have DCSync replication "
                    f"rights. While disabled accounts cannot authenticate, the ACEs remain "
                    f"and could be exploited if the accounts are re-enabled."
                ),
                priority=2,
                risk_reduction=10.0,
                effort="low",
                category="hygiene",
                remediation_steps=[
                    "Review all disabled accounts with DCSync rights",
                    "Remove replication ACEs from disabled accounts",
                    "If the accounts are decommissioned, consider deletion",
                    "Implement a process to remove rights when disabling accounts",
                ],
                powershell_script=self._generate_remove_ace_script(disabled),
                compliance_refs=[
                    "CIS - Account Management",
                    "ANSSI - Gestion des comptes obsolètes",
                ],
                affected_accounts=[a.sam_account_name for a in disabled],
            ))

    def _check_stale_accounts(self) -> None:
        """Check for stale accounts with DCSync rights."""
        stale = []
        for account in self.audit_result.accounts:
            if account.password_last_set:
                days_since = (datetime.utcnow() - account.password_last_set).days
                if days_since > 365:
                    stale.append((account, days_since))

        if stale:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-004",
                title="Stale Accounts with DCSync Rights",
                description=(
                    f"{len(stale)} account(s) with DCSync rights have not changed "
                    f"their password in over 365 days. Stale accounts with powerful "
                    f"rights are high-value targets for attackers."
                ),
                priority=2,
                risk_reduction=15.0,
                effort="medium",
                category="hygiene",
                remediation_steps=[
                    "Review stale accounts and determine if they are still needed",
                    "Reset passwords for accounts that must retain rights",
                    "Remove replication rights from accounts no longer needed",
                    "Implement password rotation policy for service accounts",
                    "Consider converting to gMSA where possible",
                ],
                compliance_refs=[
                    "CIS - Password Management",
                    "ANSSI R68 - Rotation des mots de passe",
                    "NIST 800-53 IA-5",
                ],
                affected_accounts=[f"{a.sam_account_name} ({d} days)" for a, d in stale],
            ))

    def _check_service_accounts(self) -> None:
        """Check service accounts with DCSync rights."""
        service_accounts = [
            a for a in self.audit_result.accounts
            if a.account_type == AccountType.SERVICE_ACCOUNT
        ]

        if service_accounts:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-005",
                title="Service Accounts with DCSync Rights",
                description=(
                    f"{len(service_accounts)} service account(s) have DCSync rights. "
                    f"Service accounts with replication rights are high-value targets. "
                    f"Only accounts like Azure AD Connect (MSOL_) should have these rights."
                ),
                priority=1,
                risk_reduction=20.0,
                effort="medium",
                category="service_accounts",
                remediation_steps=[
                    "Identify which service accounts legitimately need replication rights",
                    "For Azure AD Connect: verify it uses MSOL_ or AADConnect account",
                    "For unnecessary accounts: remove replication ACEs",
                    "Convert service accounts to gMSA where possible",
                    "Ensure service account passwords are complex and rotated regularly",
                    "Add legitimate service accounts to the approved baseline",
                ],
                compliance_refs=[
                    "CIS - Service Account Management",
                    "ANSSI R39 - Comptes de service",
                    "MITRE ATT&CK T1003.006",
                ],
                affected_accounts=[a.sam_account_name for a in service_accounts],
            ))

    def _check_user_accounts(self) -> None:
        """Check regular user accounts with DCSync rights."""
        user_accounts = [
            a for a in self.audit_result.accounts
            if a.account_type == AccountType.USER_ACCOUNT
        ]

        if user_accounts:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-006",
                title="Regular User Accounts with DCSync Rights - CRITICAL",
                description=(
                    f"CRITICAL: {len(user_accounts)} regular user account(s) have DCSync "
                    f"rights. Standard user accounts should NEVER have replication rights. "
                    f"This is a strong indicator of compromise or misconfiguration."
                ),
                priority=1,
                risk_reduction=35.0,
                effort="low",
                category="critical_finding",
                remediation_steps=[
                    "IMMEDIATE: Investigate how these accounts obtained DCSync rights",
                    "Check security event logs for ACL modification (Event ID 5136)",
                    "Remove replication ACEs from all regular user accounts",
                    "Reset passwords for affected accounts",
                    "Review the accounts for signs of compromise",
                    "Enable auditing on the domain NC security descriptor",
                    "Consider initiating an incident response process",
                ],
                powershell_script=self._generate_remove_ace_script(user_accounts),
                compliance_refs=[
                    "MITRE ATT&CK T1003.006 - DCSync",
                    "CIS - Principle of Least Privilege",
                    "ANSSI R42 - Droits de réplication",
                    "INCIDENT RESPONSE RECOMMENDED",
                ],
                affected_accounts=[a.sam_account_name for a in user_accounts],
            ))

    def _check_custom_groups(self) -> None:
        """Check custom groups with DCSync rights."""
        custom_groups = [
            a for a in self.audit_result.accounts
            if a.account_type == AccountType.CUSTOM_GROUP
        ]

        if custom_groups:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-007",
                title="Custom Groups with DCSync Rights",
                description=(
                    f"{len(custom_groups)} custom group(s) have DCSync rights. "
                    f"Groups beyond the default (Domain Controllers, Domain Admins, "
                    f"Enterprise Admins) should be reviewed carefully as they expand "
                    f"the attack surface through group membership."
                ),
                priority=2,
                risk_reduction=15.0,
                effort="medium",
                category="access_control",
                remediation_steps=[
                    "Review the purpose of each custom group with DCSync rights",
                    "Audit the membership of these groups for unauthorized members",
                    "If the group is not needed, remove replication ACEs",
                    "If needed, minimize membership and monitor changes",
                    "Consider delegating specific rights instead of full replication",
                ],
                powershell_script=self._generate_group_audit_script(custom_groups),
                compliance_refs=[
                    "CIS - Group Management",
                    "ANSSI R41 - Groupes d'administration",
                ],
                affected_accounts=[a.sam_account_name for a in custom_groups],
            ))

    def _check_nested_group_paths(self) -> None:
        """Check for nested group paths that grant DCSync rights."""
        nested = [
            a for a in self.audit_result.accounts
            if a.nested_via and len(a.nested_via) > 0
        ]

        if nested:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-008",
                title="Nested Group Paths to DCSync Rights",
                description=(
                    f"{len(nested)} account(s) gain DCSync rights through nested group "
                    f"membership. Nested group paths are difficult to audit and can "
                    f"inadvertently grant powerful rights to unintended accounts."
                ),
                priority=2,
                risk_reduction=10.0,
                effort="medium",
                category="access_control",
                remediation_steps=[
                    "Map all nested group paths that lead to DCSync rights",
                    "Simplify group nesting to reduce indirect right delegation",
                    "Remove unnecessary group memberships",
                    "Use direct ACE assignment instead of group nesting where appropriate",
                    "Regularly audit nested group memberships",
                ],
                compliance_refs=[
                    "CIS - Group Nesting",
                    "ANSSI R41 - Imbrication de groupes",
                ],
                affected_accounts=[a.sam_account_name for a in nested],
            ))

    def _check_admin_sd_holder(self) -> None:
        """Check AdminSDHolder protection for accounts with DCSync rights."""
        unprotected = [
            a for a in self.audit_result.accounts
            if not a.admin_sd_holder_protected
            and a.account_type in (AccountType.DOMAIN_ADMIN, AccountType.ENTERPRISE_ADMIN)
        ]

        if unprotected:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-009",
                title="Admin Accounts Without AdminSDHolder Protection",
                description=(
                    f"{len(unprotected)} administrative account(s) with DCSync rights are "
                    f"not protected by AdminSDHolder. AdminSDHolder periodically resets "
                    f"ACLs on protected accounts to prevent unauthorized permission changes."
                ),
                priority=3,
                risk_reduction=5.0,
                effort="low",
                category="protection",
                remediation_steps=[
                    "Verify AdminSDHolder is functioning correctly (SDProp runs every 60 minutes)",
                    "Check if the accounts should be members of protected groups",
                    "Verify the AdminSDHolder object ACL is not modified",
                    "Review the dsHeuristics attribute for AdminSDHolder exclusions",
                ],
                powershell_script="""
# Verify AdminSDHolder configuration
# Author: Ayi NEDJIMI - DCSyncAudit-AD
# DISCLAIMER: For authorized security auditing only.
# Review before executing.

# Check AdminSDHolder ACL
Get-ADObject -Identity "CN=AdminSDHolder,CN=System,$((Get-ADDomain).DistinguishedName)" -Properties nTSecurityDescriptor |
    Select-Object -ExpandProperty nTSecurityDescriptor |
    Select-Object -ExpandProperty Access |
    Format-Table IdentityReference, AccessControlType, ActiveDirectoryRights -AutoSize

# Check SDProp status
$rootDSE = [ADSI]"LDAP://RootDSE"
$configDN = $rootDSE.Properties["configurationNamingContext"][0]
Get-ADObject -SearchBase "CN=Directory Service,CN=Windows NT,CN=Services,$configDN" -Filter {objectClass -eq "nTDSService"} -Properties dsHeuristics |
    Select-Object dsHeuristics

# List accounts with adminCount=1 not in protected groups
Get-ADUser -Filter {adminCount -eq 1} -Properties memberOf |
    Where-Object {
        $protectedGroups = @("Domain Admins","Enterprise Admins","Schema Admins","Administrators")
        $memberGroups = $_.memberOf | ForEach-Object { (Get-ADGroup $_).Name }
        -not ($protectedGroups | Where-Object { $memberGroups -contains $_ })
    } | Select-Object SamAccountName, DistinguishedName
""".strip(),
                compliance_refs=[
                    "CIS - AdminSDHolder Configuration",
                    "ANSSI R49 - Protection AdminSDHolder",
                ],
                affected_accounts=[a.sam_account_name for a in unprotected],
            ))

    def _check_tiering_model(self) -> None:
        """Check compliance with the administrative tiering model."""
        tier0_accounts_with_issues = []
        for account in self.audit_result.accounts:
            if account.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                tier0_accounts_with_issues.append(account)

        if tier0_accounts_with_issues:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-010",
                title="Tiering Model Violations for DCSync Rights",
                description=(
                    f"DCSync rights are Tier 0 privileges that should only be held by "
                    f"Tier 0 accounts (Domain Controllers, Domain Admins, Enterprise Admins). "
                    f"{len(tier0_accounts_with_issues)} account(s) with DCSync rights "
                    f"appear to violate the tiering model."
                ),
                priority=1,
                risk_reduction=20.0,
                effort="high",
                category="tiering",
                remediation_steps=[
                    "Implement or review the AD administrative tiering model",
                    "Ensure DCSync rights are restricted to Tier 0 accounts only",
                    "Move legitimate service accounts to Tier 0 OU with appropriate protections",
                    "Remove DCSync rights from all non-Tier 0 accounts",
                    "Implement PAW (Privileged Access Workstations) for Tier 0 management",
                    "Deploy Credential Guard on Tier 0 systems",
                    "Restrict Tier 0 account logon to Tier 0 systems only",
                ],
                compliance_refs=[
                    "Microsoft - Securing Privileged Access",
                    "ANSSI R36 - Modèle de tiering",
                    "CIS - Administrative Tiering",
                ],
                affected_accounts=[a.sam_account_name for a in tier0_accounts_with_issues],
            ))

    def _check_cis_compliance(self) -> None:
        """Check CIS Benchmark compliance for DCSync rights management."""
        findings = []

        suspicious = self.audit_result.suspicious_accounts
        if suspicious:
            findings.append(
                f"CIS 2.3.10: {len(suspicious)} non-standard account(s) with replication rights"
            )

        disabled_with_rights = [a for a in self.audit_result.accounts if not a.is_enabled]
        if disabled_with_rights:
            findings.append(
                f"CIS 1.1.4: {len(disabled_with_rights)} disabled account(s) retaining high privileges"
            )

        if findings:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-011",
                title="CIS Benchmark Compliance Findings",
                description=(
                    f"The following CIS Benchmark compliance issues were identified "
                    f"related to DCSync rights management:\n"
                    + "\n".join(f"  - {f}" for f in findings)
                ),
                priority=2,
                risk_reduction=10.0,
                effort="medium",
                category="compliance",
                remediation_steps=[
                    "Review CIS Microsoft Windows Server Benchmark Section 2.3.10",
                    "Implement CIS recommendations for Active Directory access control",
                    "Ensure principle of least privilege for replication rights",
                    "Document all approved exceptions with business justification",
                    "Schedule regular CIS compliance reviews (quarterly recommended)",
                ],
                compliance_refs=[
                    "CIS Microsoft Windows Server 2019/2022 Benchmark",
                    "CIS Controls v8 - Control 3: Data Protection",
                    "CIS Controls v8 - Control 5: Account Management",
                    "CIS Controls v8 - Control 6: Access Control Management",
                ],
            ))

    def _check_anssi_compliance(self) -> None:
        """Check ANSSI compliance for DCSync rights management."""
        findings = []

        non_standard = [
            a for a in self.audit_result.accounts
            if a.risk_level != RiskLevel.LEGITIMATE
        ]
        if non_standard:
            findings.append(
                f"R42: {len(non_standard)} compte(s) non-standard avec droits de réplication"
            )

        service_accounts = [
            a for a in self.audit_result.accounts
            if a.account_type == AccountType.SERVICE_ACCOUNT
        ]
        if service_accounts:
            findings.append(
                f"R39: {len(service_accounts)} compte(s) de service avec droits DCSync"
            )

        if findings:
            self.recommendations.append(HardeningRecommendation(
                rec_id="DCSYNC-HARD-012",
                title="ANSSI Compliance Findings - Active Directory Recommendations",
                description=(
                    f"Non-conformités ANSSI identifiées pour la gestion des droits DCSync:\n"
                    + "\n".join(f"  - {f}" for f in findings)
                ),
                priority=2,
                risk_reduction=10.0,
                effort="medium",
                category="compliance",
                remediation_steps=[
                    "Consulter le guide ANSSI 'Recommandations de sécurité relatives à Active Directory'",
                    "R42: Limiter les droits de réplication aux seuls comptes légitimes",
                    "R39: Sécuriser les comptes de service (gMSA, rotation de mots de passe)",
                    "R36: Mettre en place un modèle de tiering pour l'administration",
                    "R49: Vérifier la configuration AdminSDHolder",
                    "Planifier des audits réguliers (recommandation: trimestriel)",
                ],
                compliance_refs=[
                    "ANSSI - Recommandations de sécurité relatives à Active Directory",
                    "ANSSI R36, R39, R41, R42, R49",
                    "ANSSI - Points de contrôle Active Directory",
                ],
            ))

    def _generate_monitoring_recommendations(self) -> None:
        """Generate recommendations for ongoing monitoring."""
        self.recommendations.append(HardeningRecommendation(
            rec_id="DCSYNC-HARD-013",
            title="Implement Continuous DCSync Rights Monitoring",
            description=(
                "Implement continuous monitoring to detect unauthorized changes "
                "to DCSync replication rights. This includes event log monitoring, "
                "baseline comparison, and alerting."
            ),
            priority=3,
            risk_reduction=15.0,
            effort="medium",
            category="monitoring",
            remediation_steps=[
                "Deploy audit policy for directory service access (Event ID 4662)",
                "Deploy audit policy for directory service changes (Event ID 5136)",
                "Import Sigma rules into SIEM for DCSync detection",
                "Create baseline of approved DCSync right holders",
                "Schedule regular (daily/weekly) baseline comparison",
                "Configure alerting for new DCSync right assignments",
                "Test detection rules with authorized penetration testing",
            ],
            powershell_script="""
# Enable required audit policies for DCSync monitoring
# Author: Ayi NEDJIMI - DCSyncAudit-AD
# DISCLAIMER: For authorized security auditing only.
# Review before executing.

# Enable Directory Service Access auditing
auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable

# Enable Directory Service Changes auditing
auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable

# Enable auditing on the domain NC security descriptor
$domainDN = (Get-ADDomain).DistinguishedName
$acl = Get-Acl "AD:\\$domainDN"

# Add SACL entry for monitoring security descriptor changes
$identity = [System.Security.Principal.SecurityIdentifier]::new("S-1-1-0")
$adRight = [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty
$auditFlag = [System.Security.AccessControl.AuditFlags]::Success
$inheritType = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None

$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    $identity, $adRight, $auditFlag, $inheritType
)
$acl.AddAuditRule($rule)
Set-Acl "AD:\\$domainDN" $acl

Write-Host "Audit policies configured successfully."
Write-Host "Monitor Event IDs 4662 and 5136 for DCSync-related activity."
""".strip(),
            compliance_refs=[
                "CIS Controls v8 - Control 8: Audit Log Management",
                "ANSSI - Journalisation Active Directory",
                "MITRE ATT&CK - Detection recommendations for T1003.006",
            ],
        ))

    def _generate_remove_ace_script(self, accounts: List[DCSyncAccount]) -> str:
        """Generate PowerShell script to remove DCSync ACEs for given accounts."""
        account_list = "\n".join(
            f'    "{a.sam_account_name}"  # {a.account_type.value} - Risk: {a.risk_level.value}'
            for a in accounts
        )

        return f"""
# Remove DCSync Replication Rights - Remediation Script
# Author: Ayi NEDJIMI - DCSyncAudit-AD
# DISCLAIMER: For authorized security auditing only.
# WARNING: Review each account before executing. Test in a non-production environment first.
# This script must be run with Domain Admin privileges.

Import-Module ActiveDirectory

$domainDN = (Get-ADDomain).DistinguishedName
$replicationGetChangesGuid = [GUID]"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
$replicationGetChangesAllGuid = [GUID]"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

# Accounts to remove DCSync rights from (REVIEW BEFORE EXECUTING):
$accountsToRemediate = @(
{account_list}
)

foreach ($accountName in $accountsToRemediate) {{
    Write-Host "Processing: $accountName" -ForegroundColor Yellow

    try {{
        $account = Get-ADUser -Identity $accountName -ErrorAction SilentlyContinue
        if (-not $account) {{
            $account = Get-ADGroup -Identity $accountName -ErrorAction SilentlyContinue
        }}
        if (-not $account) {{
            Write-Host "  Account not found: $accountName" -ForegroundColor Red
            continue
        }}

        $sid = $account.SID
        $acl = Get-Acl "AD:\\$domainDN"
        $acesToRemove = @()

        foreach ($ace in $acl.Access) {{
            if ($ace.IdentityReference -match $accountName -or
                ($ace.IdentityReference -is [System.Security.Principal.SecurityIdentifier] -and
                 $ace.IdentityReference.Value -eq $sid.Value)) {{
                if ($ace.ObjectType -eq $replicationGetChangesGuid -or
                    $ace.ObjectType -eq $replicationGetChangesAllGuid) {{
                    $acesToRemove += $ace
                }}
            }}
        }}

        if ($acesToRemove.Count -gt 0) {{
            foreach ($ace in $acesToRemove) {{
                $acl.RemoveAccessRule($ace) | Out-Null
                Write-Host "  Removed ACE: $($ace.ObjectType)" -ForegroundColor Green
            }}
            Set-Acl "AD:\\$domainDN" $acl
            Write-Host "  Successfully removed $($acesToRemove.Count) replication ACE(s)" -ForegroundColor Green
        }} else {{
            Write-Host "  No replication ACEs found for this account" -ForegroundColor Cyan
        }}
    }} catch {{
        Write-Host "  Error processing $accountName : $_" -ForegroundColor Red
    }}
}}

Write-Host "`nRemediation complete. Re-run DCSyncAudit-AD to verify changes." -ForegroundColor Yellow
""".strip()

    def _generate_remove_single_ace_script(self, account: DCSyncAccount) -> str:
        """Generate PowerShell script to remove DCSync ACEs for a single account."""
        return self._generate_remove_ace_script([account])

    def _generate_group_audit_script(self, groups: List[DCSyncAccount]) -> str:
        """Generate PowerShell script to audit group membership."""
        group_list = "\n".join(f'    "{g.sam_account_name}"' for g in groups)

        return f"""
# Audit Group Membership for DCSync Right Holders
# Author: Ayi NEDJIMI - DCSyncAudit-AD
# DISCLAIMER: For authorized security auditing only.

Import-Module ActiveDirectory

$groupsToAudit = @(
{group_list}
)

foreach ($groupName in $groupsToAudit) {{
    Write-Host "`n=== Group: $groupName ===" -ForegroundColor Cyan

    try {{
        $group = Get-ADGroup -Identity $groupName -Properties Description, whenCreated, managedBy
        Write-Host "  Description: $($group.Description)"
        Write-Host "  Created: $($group.whenCreated)"
        Write-Host "  Managed By: $($group.managedBy)"

        Write-Host "`n  Direct Members:" -ForegroundColor Yellow
        Get-ADGroupMember -Identity $groupName | ForEach-Object {{
            $memberType = $_.objectClass
            $enabled = if ($memberType -eq "user") {{
                (Get-ADUser $_.SamAccountName -Properties Enabled).Enabled
            }} else {{ "N/A" }}
            Write-Host "    - $($_.SamAccountName) ($memberType, Enabled: $enabled)"
        }}

        Write-Host "`n  Recursive Members (including nested):" -ForegroundColor Yellow
        Get-ADGroupMember -Identity $groupName -Recursive | ForEach-Object {{
            Write-Host "    - $($_.SamAccountName) ($($_.objectClass))"
        }}
    }} catch {{
        Write-Host "  Error auditing group $groupName : $_" -ForegroundColor Red
    }}
}}
""".strip()

    def get_remediation_plan(self) -> Dict[str, Any]:
        """
        Generate a prioritized remediation plan from all recommendations.

        Returns a structured remediation plan with phases.
        """
        if not self.recommendations:
            self.analyze()

        phase1 = [r for r in self.recommendations if r.priority == 1]
        phase2 = [r for r in self.recommendations if r.priority == 2]
        phase3 = [r for r in self.recommendations if r.priority == 3]

        total_risk_reduction = sum(r.risk_reduction for r in self.recommendations)

        plan = {
            "generated": datetime.utcnow().isoformat(),
            "domain": self.audit_result.domain,
            "current_risk_score": self.audit_result.risk_score.overall_score,
            "total_recommendations": len(self.recommendations),
            "estimated_total_risk_reduction": min(total_risk_reduction, 100.0),
            "phases": {
                "phase_1_immediate": {
                    "title": "Phase 1 - Immediate Actions (0-7 days)",
                    "description": "Critical findings requiring immediate remediation",
                    "recommendations": [r.to_dict() for r in phase1],
                    "count": len(phase1),
                },
                "phase_2_short_term": {
                    "title": "Phase 2 - Short Term Actions (7-30 days)",
                    "description": "High-priority findings for near-term remediation",
                    "recommendations": [r.to_dict() for r in phase2],
                    "count": len(phase2),
                },
                "phase_3_long_term": {
                    "title": "Phase 3 - Long Term Actions (30-90 days)",
                    "description": "Ongoing improvements and monitoring",
                    "recommendations": [r.to_dict() for r in phase3],
                    "count": len(phase3),
                },
            },
        }

        return plan

    def export_powershell_scripts(self, output_dir: str = "remediation_scripts") -> Dict[str, str]:
        """
        Export all PowerShell remediation scripts to files.

        Args:
            output_dir: Directory to save script files.

        Returns:
            Dictionary mapping recommendation IDs to file paths.
        """
        import os

        os.makedirs(output_dir, exist_ok=True)
        exported = {}

        for rec in self.recommendations:
            if rec.powershell_script:
                filename = f"{rec.rec_id.lower().replace('-', '_')}.ps1"
                filepath = os.path.join(output_dir, filename)
                try:
                    with open(filepath, "w", encoding="utf-8") as fh:
                        fh.write(f"# {rec.title}\n")
                        fh.write(f"# Priority: {rec.priority}\n")
                        fh.write(f"# Risk Reduction: {rec.risk_reduction}%\n")
                        fh.write(f"# Generated by DCSyncAudit-AD\n")
                        fh.write(f"# Author: Ayi NEDJIMI\n")
                        fh.write(f"# DISCLAIMER: For authorized security auditing only.\n")
                        fh.write(f"# WARNING: Review before executing.\n\n")
                        fh.write(rec.powershell_script)
                        fh.write("\n")
                    exported[rec.rec_id] = filepath
                except IOError as exc:
                    logger.error("Error exporting script %s: %s", rec.rec_id, exc)

        return exported
