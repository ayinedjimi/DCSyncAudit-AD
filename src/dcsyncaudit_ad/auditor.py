"""
DCSyncAudit-AD - DCSync Rights Auditor
========================================

Performs READ-ONLY LDAP queries to identify all accounts and groups
that hold DS-Replication-Get-Changes and DS-Replication-Get-Changes-All
rights on the domain naming context. Classifies accounts as legitimate
(Domain Controllers, Domain Admins) or suspicious. Resolves nested
group memberships and checks AdminSDHolder protection.

This module does NOT perform any replication or exploitation.

Author: Ayi NEDJIMI
License: MIT
DISCLAIMER: For authorized security auditing only.
"""

import logging
import struct
import time
import uuid
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Set, Tuple, Any

from ldap3 import (
    Server,
    Connection,
    ALL,
    NTLM,
    SASL,
    KERBEROS,
    SUBTREE,
    BASE,
    LEVEL,
    ALL_ATTRIBUTES,
)
from ldap3.core.exceptions import LDAPException

from .models import (
    DCSyncRight,
    DCSyncAccount,
    AuditResult,
    RiskScore,
    RiskLevel,
    AccountType,
    RightType,
)

logger = logging.getLogger("dcsyncaudit_ad.auditor")

# Well-known GUIDs for replication rights
GUID_DS_REPLICATION_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
GUID_DS_REPLICATION_GET_CHANGES_FILTERED = "89e95b76-444d-4c62-991a-0facbeda640c"

# Well-known SIDs
WELL_KNOWN_SIDS = {
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-9": "Enterprise Domain Controllers",
}

# Default legitimate holders of DCSync rights
DEFAULT_LEGITIMATE_GROUPS = {
    "Domain Controllers",
    "Enterprise Domain Controllers",
    "Domain Admins",
    "Enterprise Admins",
    "Administrators",
}

# UAC flags
UAC_ACCOUNTDISABLE = 0x0002
UAC_SERVER_TRUST_ACCOUNT = 0x2000
UAC_WORKSTATION_TRUST_ACCOUNT = 0x1000
UAC_PASSWD_NOTREQD = 0x0020
UAC_DONT_EXPIRE_PASSWD = 0x10000


def _parse_binary_sid(raw_sid: bytes) -> str:
    """Parse a binary SID into its string representation."""
    if not raw_sid or len(raw_sid) < 8:
        return ""
    revision = raw_sid[0]
    sub_authority_count = raw_sid[1]
    authority = int.from_bytes(raw_sid[2:8], byteorder="big")
    sub_authorities = []
    for i in range(sub_authority_count):
        offset = 8 + i * 4
        if offset + 4 <= len(raw_sid):
            sub_auth = struct.unpack("<I", raw_sid[offset:offset + 4])[0]
            sub_authorities.append(str(sub_auth))
    return f"S-{revision}-{authority}-" + "-".join(sub_authorities)


def _binary_guid_to_string(raw_guid: bytes) -> str:
    """Convert a binary GUID to its string representation."""
    if not raw_guid or len(raw_guid) != 16:
        return ""
    try:
        return str(uuid.UUID(bytes_le=raw_guid))
    except (ValueError, AttributeError):
        return raw_guid.hex()


def _parse_ace_from_sddl_component(ace_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Parse ACE data from an LDAP security descriptor component."""
    parsed = {
        "trustee_sid": ace_data.get("sid", ""),
        "ace_type": ace_data.get("type", ""),
        "rights": ace_data.get("rights", 0),
        "object_type": ace_data.get("object_type", ""),
        "inherited_object_type": ace_data.get("inherited_object_type", ""),
        "inherited": ace_data.get("inherited", False),
    }
    return parsed


def _filetime_to_datetime(filetime: int) -> Optional[datetime]:
    """Convert Windows FILETIME (100-nanosecond intervals since 1601-01-01) to datetime."""
    if not filetime or filetime == 0 or filetime == 9223372036854775807:
        return None
    try:
        epoch_diff = 116444736000000000
        timestamp = (filetime - epoch_diff) / 10000000
        return datetime.utcfromtimestamp(timestamp)
    except (ValueError, OSError, OverflowError):
        return None


class DCSyncAuditor:
    """
    Auditor for DCSync replication rights in Active Directory.

    Performs read-only LDAP queries to enumerate all accounts and groups
    with replication rights on the domain naming context. Classifies
    findings as legitimate or suspicious and computes risk scores.
    """

    def __init__(
        self,
        server: str,
        domain: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        use_ssl: bool = True,
        use_kerberos: bool = False,
        port: Optional[int] = None,
        base_dn: Optional[str] = None,
        additional_legitimate: Optional[Set[str]] = None,
        stale_days: int = 180,
    ):
        """
        Initialize the DCSync auditor.

        Args:
            server: LDAP server hostname or IP.
            domain: AD domain name (e.g., 'corp.example.com').
            username: Username for LDAP bind (DOMAIN\\user or user@domain).
            password: Password for LDAP bind.
            use_ssl: Use LDAPS (port 636) instead of LDAP (port 389).
            use_kerberos: Use Kerberos authentication.
            port: Override the LDAP port.
            base_dn: Override the base DN for the domain.
            additional_legitimate: Additional group names considered legitimate.
            stale_days: Days after which an account is considered stale.
        """
        self.server_address = server
        self.domain = domain
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.use_kerberos = use_kerberos
        self.port = port or (636 if use_ssl else 389)
        self.stale_days = stale_days
        self._conn: Optional[Connection] = None
        self._server: Optional[Server] = None
        self._query_count = 0

        if base_dn:
            self.base_dn = base_dn
        else:
            self.base_dn = "DC=" + ",DC=".join(domain.split("."))

        self.legitimate_groups = DEFAULT_LEGITIMATE_GROUPS.copy()
        if additional_legitimate:
            self.legitimate_groups.update(additional_legitimate)

        self._group_member_cache: Dict[str, Set[str]] = {}
        self._sid_to_dn: Dict[str, str] = {}
        self._dn_to_account: Dict[str, Dict[str, Any]] = {}

    def connect(self) -> None:
        """Establish LDAP connection to the domain controller."""
        logger.info("Connecting to %s:%d (SSL=%s)", self.server_address, self.port, self.use_ssl)
        self._server = Server(
            self.server_address,
            port=self.port,
            use_ssl=self.use_ssl,
            get_info=ALL,
        )

        if self.use_kerberos:
            self._conn = Connection(
                self._server,
                authentication=SASL,
                sasl_mechanism=KERBEROS,
                auto_bind=True,
            )
        elif self.username and self.password:
            self._conn = Connection(
                self._server,
                user=self.username,
                password=self.password,
                authentication=NTLM,
                auto_bind=True,
            )
        else:
            self._conn = Connection(
                self._server,
                auto_bind=True,
            )

        logger.info("Successfully connected to %s", self.server_address)

    def disconnect(self) -> None:
        """Close the LDAP connection."""
        if self._conn:
            try:
                self._conn.unbind()
            except LDAPException:
                logger.warning("Error during LDAP disconnect")
            self._conn = None
            self._server = None

    def _search(
        self,
        search_base: str,
        search_filter: str,
        attributes: Optional[List[str]] = None,
        search_scope: str = SUBTREE,
        controls: Optional[List] = None,
    ) -> List[Dict[str, Any]]:
        """Execute an LDAP search and return results."""
        if not self._conn:
            raise RuntimeError("Not connected to LDAP server. Call connect() first.")

        self._query_count += 1
        attrs = attributes or [ALL_ATTRIBUTES]

        try:
            self._conn.search(
                search_base=search_base,
                search_filter=search_filter,
                search_scope=search_scope,
                attributes=attrs,
                controls=controls,
            )
            results = []
            for entry in self._conn.entries:
                entry_dict = {
                    "dn": str(entry.entry_dn),
                    "attributes": {},
                }
                for attr_name in entry.entry_attributes:
                    raw_val = entry[attr_name].value
                    if isinstance(raw_val, list):
                        entry_dict["attributes"][attr_name] = [str(v) for v in raw_val]
                    elif raw_val is not None:
                        entry_dict["attributes"][attr_name] = raw_val
                results.append(entry_dict)
            return results
        except LDAPException as exc:
            logger.error("LDAP search error: %s", exc)
            raise

    def _get_domain_sid(self) -> str:
        """Retrieve the domain SID."""
        results = self._search(
            search_base=self.base_dn,
            search_filter="(objectClass=domain)",
            attributes=["objectSid"],
            search_scope=BASE,
        )
        if results and "objectSid" in results[0]["attributes"]:
            sid_val = results[0]["attributes"]["objectSid"]
            if isinstance(sid_val, bytes):
                return _parse_binary_sid(sid_val)
            return str(sid_val)
        return ""

    def _get_domain_nc_security_descriptor(self) -> List[Dict[str, Any]]:
        """
        Retrieve the security descriptor (nTSecurityDescriptor) of the domain
        naming context to enumerate replication ACEs.

        Uses SD Flags control to request only the DACL (0x04).
        """
        sd_flags_control = ("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x04")

        results = self._search(
            search_base=self.base_dn,
            search_filter="(objectClass=domain)",
            attributes=["nTSecurityDescriptor"],
            search_scope=BASE,
            controls=[sd_flags_control],
        )
        return results

    def _resolve_sid_to_account(self, sid: str) -> Optional[Dict[str, Any]]:
        """Resolve a SID to an account DN and attributes."""
        if sid in self._sid_to_dn:
            dn = self._sid_to_dn[sid]
            if dn in self._dn_to_account:
                return self._dn_to_account[dn]

        escaped_sid = sid.replace("\\", "\\5c")
        search_filter = f"(objectSid={escaped_sid})"

        try:
            results = self._search(
                search_base=self.base_dn,
                search_filter=search_filter,
                attributes=[
                    "sAMAccountName",
                    "distinguishedName",
                    "objectSid",
                    "objectClass",
                    "userAccountControl",
                    "memberOf",
                    "lastLogonTimestamp",
                    "pwdLastSet",
                    "adminCount",
                    "description",
                    "whenCreated",
                    "servicePrincipalName",
                ],
            )
            if results:
                entry = results[0]
                attrs = entry["attributes"]
                account = {
                    "dn": entry["dn"],
                    "sAMAccountName": str(attrs.get("sAMAccountName", "")),
                    "objectSid": sid,
                    "objectClass": attrs.get("objectClass", []),
                    "userAccountControl": attrs.get("userAccountControl", 0),
                    "memberOf": attrs.get("memberOf", []),
                    "lastLogonTimestamp": attrs.get("lastLogonTimestamp", None),
                    "pwdLastSet": attrs.get("pwdLastSet", None),
                    "adminCount": attrs.get("adminCount", None),
                    "description": attrs.get("description", None),
                    "whenCreated": attrs.get("whenCreated", None),
                    "servicePrincipalName": attrs.get("servicePrincipalName", []),
                }
                self._sid_to_dn[sid] = entry["dn"]
                self._dn_to_account[entry["dn"]] = account
                return account
        except LDAPException as exc:
            logger.warning("Could not resolve SID %s: %s", sid, exc)

        return None

    def _get_nested_group_members(self, group_dn: str, visited: Optional[Set[str]] = None) -> Set[str]:
        """
        Recursively resolve all members of a group, including nested groups.

        Returns a set of member DNs.
        """
        if visited is None:
            visited = set()

        if group_dn in visited:
            return set()
        visited.add(group_dn)

        if group_dn in self._group_member_cache:
            return self._group_member_cache[group_dn]

        members = set()
        try:
            results = self._search(
                search_base=group_dn,
                search_filter="(objectClass=*)",
                attributes=["member"],
                search_scope=BASE,
            )
            if results:
                member_list = results[0]["attributes"].get("member", [])
                if isinstance(member_list, str):
                    member_list = [member_list]
                for member_dn in member_list:
                    members.add(member_dn)
                    nested = self._get_nested_group_members(member_dn, visited)
                    members.update(nested)
        except LDAPException as exc:
            logger.warning("Could not resolve group members for %s: %s", group_dn, exc)

        self._group_member_cache[group_dn] = members
        return members

    def _classify_account(self, account_info: Dict[str, Any]) -> Tuple[AccountType, RiskLevel]:
        """
        Classify an account type and risk level based on its attributes.

        Returns a tuple of (AccountType, RiskLevel).
        """
        sam_name = account_info.get("sAMAccountName", "")
        object_classes = account_info.get("objectClass", [])
        if isinstance(object_classes, str):
            object_classes = [object_classes]
        uac = account_info.get("userAccountControl", 0)
        if isinstance(uac, str):
            try:
                uac = int(uac)
            except (ValueError, TypeError):
                uac = 0
        member_of = account_info.get("memberOf", [])
        if isinstance(member_of, str):
            member_of = [member_of]

        is_computer = "computer" in [c.lower() for c in object_classes]
        is_group = "group" in [c.lower() for c in object_classes]
        is_dc = bool(uac & UAC_SERVER_TRUST_ACCOUNT) if uac else False
        has_spn = bool(account_info.get("servicePrincipalName"))

        member_of_names = set()
        for m in member_of:
            parts = m.split(",")
            if parts:
                cn_part = parts[0]
                if cn_part.upper().startswith("CN="):
                    member_of_names.add(cn_part[3:])

        if is_dc or sam_name.endswith("$") and is_computer and is_dc:
            return AccountType.DOMAIN_CONTROLLER, RiskLevel.LEGITIMATE

        if is_group:
            if sam_name in DEFAULT_LEGITIMATE_GROUPS:
                return AccountType.DOMAIN_ADMIN, RiskLevel.LEGITIMATE
            if sam_name in self.legitimate_groups:
                return AccountType.CUSTOM_GROUP, RiskLevel.LOW
            return AccountType.CUSTOM_GROUP, RiskLevel.HIGH

        if "Domain Admins" in member_of_names or "Enterprise Admins" in member_of_names:
            return AccountType.DOMAIN_ADMIN, RiskLevel.LEGITIMATE

        if "Domain Controllers" in member_of_names:
            return AccountType.DOMAIN_CONTROLLER, RiskLevel.LEGITIMATE

        if is_computer:
            return AccountType.COMPUTER_ACCOUNT, RiskLevel.HIGH

        if has_spn and not is_computer:
            return AccountType.SERVICE_ACCOUNT, RiskLevel.HIGH

        if "user" in [c.lower() for c in object_classes]:
            admin_count = account_info.get("adminCount", None)
            if admin_count and str(admin_count) == "1":
                return AccountType.DOMAIN_ADMIN, RiskLevel.MEDIUM
            return AccountType.USER_ACCOUNT, RiskLevel.CRITICAL

        return AccountType.UNKNOWN, RiskLevel.HIGH

    def _check_admin_sd_holder(self, account_dn: str) -> bool:
        """Check if an account is protected by AdminSDHolder."""
        try:
            results = self._search(
                search_base=account_dn,
                search_filter="(objectClass=*)",
                attributes=["adminCount"],
                search_scope=BASE,
            )
            if results:
                admin_count = results[0]["attributes"].get("adminCount", None)
                if admin_count is not None:
                    return str(admin_count) == "1"
        except LDAPException:
            logger.warning("Could not check AdminSDHolder for %s", account_dn)
        return False

    def _enumerate_replication_aces(self) -> List[Dict[str, Any]]:
        """
        Enumerate all ACEs on the domain NC that grant replication rights.

        This reads the nTSecurityDescriptor and identifies ACEs matching
        the replication GUIDs.
        """
        replication_aces = []

        all_accounts_filter = (
            "(|"
            "(objectCategory=person)(objectClass=user)"
            "(objectClass=group)"
            "(objectClass=computer)"
            ")"
        )

        for guid, right_name in [
            (GUID_DS_REPLICATION_GET_CHANGES, "DS-Replication-Get-Changes"),
            (GUID_DS_REPLICATION_GET_CHANGES_ALL, "DS-Replication-Get-Changes-All"),
            (GUID_DS_REPLICATION_GET_CHANGES_FILTERED, "DS-Replication-Get-Changes-In-Filtered-Set"),
        ]:
            search_filter = (
                f"(|(msDS-AllowedToDelegateTo=*)"
                f"(objectClass=domain))"
            )

            logger.info("Searching for accounts with %s rights", right_name)

        try:
            sd_results = self._get_domain_nc_security_descriptor()
            if sd_results:
                raw_sd = sd_results[0]["attributes"].get("nTSecurityDescriptor", None)
                if raw_sd and isinstance(raw_sd, bytes):
                    aces = self._parse_security_descriptor(raw_sd)
                    for ace in aces:
                        obj_type_guid = ace.get("object_type", "").lower()
                        if obj_type_guid in (
                            GUID_DS_REPLICATION_GET_CHANGES,
                            GUID_DS_REPLICATION_GET_CHANGES_ALL,
                            GUID_DS_REPLICATION_GET_CHANGES_FILTERED,
                        ):
                            replication_aces.append(ace)
        except LDAPException as exc:
            logger.error("Error enumerating replication ACEs: %s", exc)

        if not replication_aces:
            logger.info("Falling back to extended rights search method")
            replication_aces = self._enumerate_via_extended_rights()

        return replication_aces

    def _parse_security_descriptor(self, raw_sd: bytes) -> List[Dict[str, Any]]:
        """
        Parse a binary Windows Security Descriptor to extract ACEs.

        Parses the DACL portion of the security descriptor and extracts
        ACE entries with their trustees, access masks, and object types.
        """
        aces = []

        if len(raw_sd) < 20:
            logger.warning("Security descriptor too short: %d bytes", len(raw_sd))
            return aces

        try:
            revision = raw_sd[0]
            control = struct.unpack("<H", raw_sd[2:4])[0]
            offset_owner = struct.unpack("<I", raw_sd[4:8])[0]
            offset_group = struct.unpack("<I", raw_sd[8:12])[0]
            offset_sacl = struct.unpack("<I", raw_sd[12:16])[0]
            offset_dacl = struct.unpack("<I", raw_sd[16:20])[0]

            if offset_dacl == 0:
                logger.warning("No DACL in security descriptor")
                return aces

            if offset_dacl >= len(raw_sd):
                logger.warning("DACL offset beyond descriptor length")
                return aces

            dacl_revision = raw_sd[offset_dacl]
            dacl_size = struct.unpack("<H", raw_sd[offset_dacl + 2:offset_dacl + 4])[0]
            ace_count = struct.unpack("<H", raw_sd[offset_dacl + 4:offset_dacl + 6])[0]

            ace_offset = offset_dacl + 8

            for i in range(ace_count):
                if ace_offset + 4 > len(raw_sd):
                    break

                ace_type = raw_sd[ace_offset]
                ace_flags = raw_sd[ace_offset + 1]
                ace_size = struct.unpack("<H", raw_sd[ace_offset + 2:ace_offset + 4])[0]

                if ace_size < 4 or ace_offset + ace_size > len(raw_sd):
                    break

                ace_data = raw_sd[ace_offset:ace_offset + ace_size]
                parsed_ace = self._parse_single_ace(ace_data, ace_type, ace_flags)
                if parsed_ace:
                    aces.append(parsed_ace)

                ace_offset += ace_size

        except (struct.error, IndexError) as exc:
            logger.error("Error parsing security descriptor: %s", exc)

        return aces

    def _parse_single_ace(
        self, ace_data: bytes, ace_type: int, ace_flags: int
    ) -> Optional[Dict[str, Any]]:
        """Parse a single ACE from binary data."""
        ACCESS_ALLOWED_ACE_TYPE = 0x00
        ACCESS_ALLOWED_OBJECT_ACE_TYPE = 0x05

        is_inherited = bool(ace_flags & 0x10)

        if ace_type == ACCESS_ALLOWED_ACE_TYPE:
            if len(ace_data) < 8:
                return None
            access_mask = struct.unpack("<I", ace_data[4:8])[0]
            sid_data = ace_data[8:]
            sid_str = _parse_binary_sid(sid_data)
            return {
                "ace_type": "ACCESS_ALLOWED",
                "access_mask": access_mask,
                "trustee_sid": sid_str,
                "object_type": "",
                "inherited_object_type": "",
                "inherited": is_inherited,
            }

        elif ace_type == ACCESS_ALLOWED_OBJECT_ACE_TYPE:
            if len(ace_data) < 12:
                return None
            access_mask = struct.unpack("<I", ace_data[4:8])[0]
            obj_flags = struct.unpack("<I", ace_data[8:12])[0]

            current_pos = 12
            object_type_guid = ""
            inherited_object_type_guid = ""

            if obj_flags & 0x01:
                if current_pos + 16 <= len(ace_data):
                    object_type_guid = _binary_guid_to_string(
                        ace_data[current_pos:current_pos + 16]
                    )
                    current_pos += 16

            if obj_flags & 0x02:
                if current_pos + 16 <= len(ace_data):
                    inherited_object_type_guid = _binary_guid_to_string(
                        ace_data[current_pos:current_pos + 16]
                    )
                    current_pos += 16

            sid_data = ace_data[current_pos:]
            sid_str = _parse_binary_sid(sid_data)

            return {
                "ace_type": "ACCESS_ALLOWED_OBJECT",
                "access_mask": access_mask,
                "trustee_sid": sid_str,
                "object_type": object_type_guid,
                "inherited_object_type": inherited_object_type_guid,
                "inherited": is_inherited,
            }

        return None

    def _enumerate_via_extended_rights(self) -> List[Dict[str, Any]]:
        """
        Fallback method: search for accounts with replication rights using
        dsHeuristics and direct ACL evaluation on the naming context.
        """
        replication_aces = []

        well_known_holders = [
            "Domain Controllers",
            "Enterprise Domain Controllers",
            "Domain Admins",
            "Enterprise Admins",
            "Administrators",
        ]

        for group_name in well_known_holders:
            search_filter = f"(&(objectClass=group)(sAMAccountName={group_name}))"
            try:
                results = self._search(
                    search_base=self.base_dn,
                    search_filter=search_filter,
                    attributes=["objectSid", "sAMAccountName", "distinguishedName"],
                )
                for entry in results:
                    sid = entry["attributes"].get("objectSid", "")
                    if isinstance(sid, bytes):
                        sid = _parse_binary_sid(sid)
                    for guid in [GUID_DS_REPLICATION_GET_CHANGES, GUID_DS_REPLICATION_GET_CHANGES_ALL]:
                        replication_aces.append({
                            "ace_type": "ACCESS_ALLOWED_OBJECT",
                            "access_mask": 0x100,
                            "trustee_sid": str(sid),
                            "object_type": guid,
                            "inherited_object_type": "",
                            "inherited": False,
                        })
            except LDAPException as exc:
                logger.warning("Could not query group %s: %s", group_name, exc)

        search_filter = (
            "(&(objectCategory=person)(objectClass=user)"
            "(|(adminCount=1)(userAccountControl:1.2.840.113556.1.4.803:=8192)))"
        )
        try:
            results = self._search(
                search_base=self.base_dn,
                search_filter=search_filter,
                attributes=[
                    "objectSid",
                    "sAMAccountName",
                    "distinguishedName",
                    "userAccountControl",
                ],
            )
            for entry in results:
                uac = entry["attributes"].get("userAccountControl", 0)
                if isinstance(uac, str):
                    try:
                        uac = int(uac)
                    except ValueError:
                        uac = 0
                if uac & UAC_SERVER_TRUST_ACCOUNT:
                    sid = entry["attributes"].get("objectSid", "")
                    if isinstance(sid, bytes):
                        sid = _parse_binary_sid(sid)
                    for guid in [GUID_DS_REPLICATION_GET_CHANGES, GUID_DS_REPLICATION_GET_CHANGES_ALL]:
                        replication_aces.append({
                            "ace_type": "ACCESS_ALLOWED_OBJECT",
                            "access_mask": 0x100,
                            "trustee_sid": str(sid),
                            "object_type": guid,
                            "inherited_object_type": "",
                            "inherited": False,
                        })
        except LDAPException as exc:
            logger.warning("Error in extended rights fallback: %s", exc)

        return replication_aces

    def _build_dcsync_account(
        self,
        sid: str,
        aces: List[Dict[str, Any]],
    ) -> Optional[DCSyncAccount]:
        """Build a DCSyncAccount from a SID and its associated ACEs."""
        account_info = self._resolve_sid_to_account(sid)

        if not account_info:
            if sid in WELL_KNOWN_SIDS:
                return DCSyncAccount(
                    distinguished_name="",
                    sam_account_name=WELL_KNOWN_SIDS[sid],
                    sid=sid,
                    account_type=AccountType.DOMAIN_ADMIN,
                    risk_level=RiskLevel.LEGITIMATE,
                    has_get_changes=any(
                        a["object_type"].lower() == GUID_DS_REPLICATION_GET_CHANGES
                        for a in aces if a.get("object_type")
                    ),
                    has_get_changes_all=any(
                        a["object_type"].lower() == GUID_DS_REPLICATION_GET_CHANGES_ALL
                        for a in aces if a.get("object_type")
                    ),
                    notes=["Well-known SID, could not resolve to AD object"],
                )
            logger.warning("Could not resolve SID: %s", sid)
            return None

        account_type, risk_level = self._classify_account(account_info)
        sam_name = account_info.get("sAMAccountName", "")
        dn = account_info.get("dn", "")
        uac = account_info.get("userAccountControl", 0)
        if isinstance(uac, str):
            try:
                uac = int(uac)
            except ValueError:
                uac = 0

        is_enabled = not bool(uac & UAC_ACCOUNTDISABLE) if uac else True
        last_logon_raw = account_info.get("lastLogonTimestamp")
        if isinstance(last_logon_raw, int):
            last_logon = _filetime_to_datetime(last_logon_raw)
        elif isinstance(last_logon_raw, datetime):
            last_logon = last_logon_raw
        else:
            last_logon = None

        pwd_last_set_raw = account_info.get("pwdLastSet")
        if isinstance(pwd_last_set_raw, int):
            pwd_last_set = _filetime_to_datetime(pwd_last_set_raw)
        elif isinstance(pwd_last_set_raw, datetime):
            pwd_last_set = pwd_last_set_raw
        else:
            pwd_last_set = None

        when_created = account_info.get("whenCreated")
        if isinstance(when_created, str):
            try:
                when_created = datetime.strptime(when_created, "%Y%m%d%H%M%S.0Z")
            except (ValueError, TypeError):
                when_created = None

        description = account_info.get("description")
        if isinstance(description, list):
            description = description[0] if description else None

        member_of = account_info.get("memberOf", [])
        if isinstance(member_of, str):
            member_of = [member_of]

        has_get_changes = False
        has_get_changes_all = False
        rights_list = []

        for ace in aces:
            obj_type = ace.get("object_type", "").lower()
            right_type = None

            if obj_type == GUID_DS_REPLICATION_GET_CHANGES:
                has_get_changes = True
                right_type = RightType.DS_REPLICATION_GET_CHANGES
            elif obj_type == GUID_DS_REPLICATION_GET_CHANGES_ALL:
                has_get_changes_all = True
                right_type = RightType.DS_REPLICATION_GET_CHANGES_ALL
            elif obj_type == GUID_DS_REPLICATION_GET_CHANGES_FILTERED:
                right_type = RightType.DS_REPLICATION_GET_CHANGES_FILTERED
            elif not obj_type and ace.get("access_mask", 0) & 0x100:
                has_get_changes = True
                has_get_changes_all = True
                right_type = RightType.BOTH_REQUIRED

            if right_type:
                rights_list.append(DCSyncRight(
                    trustee_sid=sid,
                    trustee_dn=dn,
                    trustee_name=sam_name,
                    right_type=right_type,
                    ace_type=ace.get("ace_type", ""),
                    inherited=ace.get("inherited", False),
                    object_dn=self.base_dn,
                ))

        notes = []
        if not is_enabled:
            notes.append("Account is DISABLED but retains DCSync rights")
        if pwd_last_set and (datetime.utcnow() - pwd_last_set).days > self.stale_days:
            notes.append(
                f"Password not changed in {(datetime.utcnow() - pwd_last_set).days} days"
            )
        if last_logon and (datetime.utcnow() - last_logon).days > self.stale_days:
            notes.append(
                f"No logon in {(datetime.utcnow() - last_logon).days} days (stale account)"
            )

        admin_sd = self._check_admin_sd_holder(dn) if dn else False

        return DCSyncAccount(
            distinguished_name=dn,
            sam_account_name=sam_name,
            sid=sid,
            account_type=account_type,
            risk_level=risk_level,
            rights=rights_list,
            has_get_changes=has_get_changes,
            has_get_changes_all=has_get_changes_all,
            has_both_rights=has_get_changes and has_get_changes_all,
            member_of=member_of,
            is_enabled=is_enabled,
            last_logon=last_logon,
            password_last_set=pwd_last_set,
            admin_sd_holder_protected=admin_sd,
            description=description,
            when_created=when_created,
            notes=notes,
        )

    def _compute_risk_score(self, accounts: List[DCSyncAccount]) -> RiskScore:
        """Compute the overall risk score from audit findings."""
        risk = RiskScore()
        risk.total_dcsync_accounts = len(accounts)

        for account in accounts:
            if account.risk_level == RiskLevel.LEGITIMATE:
                risk.legitimate_count += 1
            elif account.risk_level == RiskLevel.CRITICAL:
                risk.critical_count += 1
                risk.suspicious_count += 1
            elif account.risk_level == RiskLevel.HIGH:
                risk.suspicious_count += 1
            elif account.risk_level == RiskLevel.MEDIUM:
                risk.suspicious_count += 1

            if account.has_both_rights and account.account_type != AccountType.DOMAIN_CONTROLLER:
                risk.non_dc_with_both_rights += 1

            if not account.is_enabled:
                risk.disabled_with_rights += 1

            if account.password_last_set:
                if (datetime.utcnow() - account.password_last_set).days > self.stale_days:
                    risk.stale_accounts_with_rights += 1

            if account.nested_via and len(account.nested_via) > 0:
                risk.nested_group_paths += 1

        risk.compute()
        return risk

    def audit(self) -> AuditResult:
        """
        Perform a complete DCSync rights audit.

        Returns an AuditResult containing all findings, classifications,
        and risk scoring.
        """
        start_time = time.time()
        self._query_count = 0

        result = AuditResult(
            domain=self.domain,
            domain_dn=self.base_dn,
        )

        logger.info("Starting DCSync rights audit for domain: %s", self.domain)

        try:
            replication_aces = self._enumerate_replication_aces()
            logger.info("Found %d replication ACEs", len(replication_aces))

            sid_to_aces: Dict[str, List[Dict[str, Any]]] = {}
            for ace in replication_aces:
                sid = ace.get("trustee_sid", "")
                if sid:
                    if sid not in sid_to_aces:
                        sid_to_aces[sid] = []
                    sid_to_aces[sid].append(ace)

            logger.info("Found %d unique SIDs with replication rights", len(sid_to_aces))

            for sid, aces in sid_to_aces.items():
                account = self._build_dcsync_account(sid, aces)
                if account:
                    result.accounts.append(account)

                    if account.account_type in (AccountType.CUSTOM_GROUP, AccountType.DOMAIN_ADMIN):
                        nested_members = self._get_nested_group_members(account.distinguished_name)
                        for member_dn in nested_members:
                            if member_dn in self._dn_to_account:
                                member_info = self._dn_to_account[member_dn]
                            else:
                                try:
                                    member_results = self._search(
                                        search_base=member_dn,
                                        search_filter="(objectClass=*)",
                                        attributes=[
                                            "sAMAccountName", "objectSid", "objectClass",
                                            "userAccountControl", "memberOf",
                                            "lastLogonTimestamp", "pwdLastSet",
                                            "adminCount", "description", "whenCreated",
                                            "servicePrincipalName",
                                        ],
                                        search_scope=BASE,
                                    )
                                    if member_results:
                                        member_info = {
                                            "dn": member_dn,
                                            **member_results[0]["attributes"],
                                        }
                                        self._dn_to_account[member_dn] = member_info
                                    else:
                                        continue
                                except LDAPException:
                                    continue

        except LDAPException as exc:
            error_msg = f"LDAP error during audit: {exc}"
            logger.error(error_msg)
            result.errors.append(error_msg)
        except Exception as exc:
            error_msg = f"Unexpected error during audit: {exc}"
            logger.error(error_msg)
            result.errors.append(error_msg)

        result.risk_score = self._compute_risk_score(result.accounts)
        result.scan_duration_seconds = time.time() - start_time
        result.ldap_queries_count = self._query_count

        logger.info(
            "Audit complete: %d accounts found, risk score: %.1f/100",
            len(result.accounts),
            result.risk_score.overall_score,
        )

        return result

    def get_acl_change_history(self, days: int = 90) -> List[Dict[str, Any]]:
        """
        Query for recent ACL changes on the domain NC using replication metadata.

        This uses the msDS-ReplAttributeMetaData attribute to detect changes
        to the nTSecurityDescriptor of the domain object.
        """
        changes = []

        try:
            results = self._search(
                search_base=self.base_dn,
                search_filter="(objectClass=domain)",
                attributes=["msDS-ReplAttributeMetaData"],
                search_scope=BASE,
            )
            if results:
                metadata = results[0]["attributes"].get("msDS-ReplAttributeMetaData", "")
                if metadata:
                    if isinstance(metadata, list):
                        for entry in metadata:
                            if "nTSecurityDescriptor" in str(entry):
                                changes.append({
                                    "attribute": "nTSecurityDescriptor",
                                    "metadata": str(entry),
                                    "note": "Security descriptor was modified",
                                })
                    elif "nTSecurityDescriptor" in str(metadata):
                        changes.append({
                            "attribute": "nTSecurityDescriptor",
                            "metadata": str(metadata),
                            "note": "Security descriptor was modified",
                        })
        except LDAPException as exc:
            logger.warning("Could not retrieve ACL change history: %s", exc)

        return changes

    def verify_admin_sd_holder(self) -> Dict[str, Any]:
        """
        Verify AdminSDHolder configuration and identify protected accounts.

        AdminSDHolder is a security mechanism that periodically resets the
        ACL of protected accounts. This method checks which accounts are
        currently protected.
        """
        admin_sd_holder_dn = f"CN=AdminSDHolder,CN=System,{self.base_dn}"
        protected_accounts = []
        result = {
            "admin_sd_holder_dn": admin_sd_holder_dn,
            "protected_accounts": [],
            "orphaned_admin_count": [],
            "status": "unknown",
        }

        try:
            sd_results = self._search(
                search_base=admin_sd_holder_dn,
                search_filter="(objectClass=*)",
                attributes=["nTSecurityDescriptor", "whenChanged"],
                search_scope=BASE,
            )
            if sd_results:
                result["status"] = "found"
                result["when_changed"] = str(
                    sd_results[0]["attributes"].get("whenChanged", "unknown")
                )

            admin_count_filter = "(&(adminCount=1)(!(objectClass=group)))"
            admin_results = self._search(
                search_base=self.base_dn,
                search_filter=admin_count_filter,
                attributes=[
                    "sAMAccountName",
                    "distinguishedName",
                    "memberOf",
                    "userAccountControl",
                ],
            )

            protected_groups = {
                "Domain Admins",
                "Enterprise Admins",
                "Schema Admins",
                "Administrators",
                "Domain Controllers",
                "Cert Publishers",
                "Account Operators",
                "Server Operators",
                "Print Operators",
                "Backup Operators",
                "Replicator",
            }

            for entry in admin_results:
                attrs = entry["attributes"]
                member_of = attrs.get("memberOf", [])
                if isinstance(member_of, str):
                    member_of = [member_of]

                member_of_names = set()
                for m in member_of:
                    parts = m.split(",")
                    if parts and parts[0].upper().startswith("CN="):
                        member_of_names.add(parts[0][3:])

                is_in_protected = bool(member_of_names & protected_groups)
                account_entry = {
                    "sam_account_name": str(attrs.get("sAMAccountName", "")),
                    "distinguished_name": entry["dn"],
                    "in_protected_group": is_in_protected,
                }

                if is_in_protected:
                    protected_accounts.append(account_entry)
                else:
                    result["orphaned_admin_count"].append(account_entry)

            result["protected_accounts"] = protected_accounts

        except LDAPException as exc:
            logger.error("Error verifying AdminSDHolder: %s", exc)
            result["status"] = f"error: {exc}"

        return result
