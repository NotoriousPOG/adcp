"""Canonical data models and control-relation catalog for AD Control Paths."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class NodeType(str, Enum):
    DOMAIN = "Domain"
    USER = "User"
    GROUP = "Group"
    COMPUTER = "Computer"
    OU = "OU"
    GPO = "GPO"
    CONTAINER = "Container"
    CERT_TEMPLATE = "CertTemplate"
    MAILBOX = "Mailbox"


class Tier(int, Enum):
    TIER_0 = 0
    TIER_1 = 1
    TIER_2 = 2
    UNKNOWN = 99


class EdgeCategory(str, Enum):
    GROUP = "Group"
    ACL = "ACL"
    GPO = "GPO"
    DELEGATION = "Delegation"
    LOCAL_ADMIN = "LocalAdmin"
    ADCS = "ADCS"
    EXCHANGE = "Exchange"
    HIERARCHY = "Hierarchy"


class EdgeType(str, Enum):
    # Group membership
    MEMBER_OF = "MEMBER_OF"
    # ACL / Security Descriptor control edges
    OWNS = "OWNS"
    GENERIC_ALL = "GENERIC_ALL"
    GENERIC_WRITE = "GENERIC_WRITE"
    WRITE_DACL = "WRITE_DACL"
    WRITE_OWNER = "WRITE_OWNER"
    ADD_MEMBER = "ADD_MEMBER"
    FORCE_CHANGE_PASSWORD = "FORCE_CHANGE_PASSWORD"
    ALL_EXTENDED_RIGHTS = "ALL_EXTENDED_RIGHTS"
    DCSYNC = "DCSYNC"
    WRITE_KEY_CREDENTIAL_LINK = "WRITE_KEY_CREDENTIAL_LINK"
    # GPO & Hierarchy
    GPLINK = "GPLINK"
    CONTAINS = "CONTAINS"
    CAN_EDIT_GPO = "CAN_EDIT_GPO"
    # Local admin & Delegation
    ADMIN_TO = "ADMIN_TO"
    CAN_RDP = "CAN_RDP"
    CAN_PSREMOTE = "CAN_PSREMOTE"
    ALLOWED_TO_DELEGATE = "ALLOWED_TO_DELEGATE"
    ALLOWED_TO_ACT = "ALLOWED_TO_ACT"
    UNCONSTRAINED_DELEGATION = "UNCONSTRAINED_DELEGATION"
    # ADCS
    ENROLLS_IN = "ENROLLS_IN"
    ESC1_CONTROL = "ESC1_CONTROL"
    # Exchange / Data access (ANSSI "CEO's emails")
    FULL_ACCESS_MAILBOX = "FULL_ACCESS_MAILBOX"
    WRITE_EXCHANGE_PERMISSIONS = "WRITE_EXCHANGE_PERMISSIONS"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EdgeMetadata(BaseModel):
    edge_type: EdgeType
    category: EdgeCategory
    severity: Severity
    is_structural: bool = False
    description: str
    remediation: str
    reference: str = "ANSSI Active Directory Security Recommendations"


EDGE_CATALOG: dict[EdgeType, EdgeMetadata] = {
    EdgeType.MEMBER_OF: EdgeMetadata(
        edge_type=EdgeType.MEMBER_OF,
        category=EdgeCategory.GROUP,
        severity=Severity.INFO,
        is_structural=True,
        description="Reported direct membership. Authorization depends on group type, scope and the effective token.",
        remediation="Review group membership and remove unnecessary principals following least-privilege and AD tiering boundaries.",
    ),
    EdgeType.OWNS: EdgeMetadata(
        edge_type=EdgeType.OWNS,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal is the Owner of the target object and can implicitly modify its DACL to grant full control.",
        remediation="Reassign object ownership to a Tier-0 administrative group (e.g., Domain Admins or SYSTEM).",
    ),
    EdgeType.GENERIC_ALL: EdgeMetadata(
        edge_type=EdgeType.GENERIC_ALL,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal has GenericAll (Full Control) over the target object, allowing complete takeover.",
        remediation="Remove the explicit GenericAll ACE from the target object's DACL and replace with scoped delegated permissions.",
    ),
    EdgeType.GENERIC_WRITE: EdgeMetadata(
        edge_type=EdgeType.GENERIC_WRITE,
        category=EdgeCategory.ACL,
        severity=Severity.HIGH,
        description="Principal can modify writable attributes (e.g., SPNs, logon scripts, or group policy links) on the target.",
        remediation="Remove GenericWrite ACE and restrict write permissions to specific non-sensitive attributes.",
    ),
    EdgeType.WRITE_DACL: EdgeMetadata(
        edge_type=EdgeType.WRITE_DACL,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal can modify the target's Discretionary Access Control List (DACL) to grant itself arbitrary rights.",
        remediation="Revoke WriteDacl permission on the target object and verify AdminSDHolder protection if Tier 0.",
    ),
    EdgeType.WRITE_OWNER: EdgeMetadata(
        edge_type=EdgeType.WRITE_OWNER,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal can take ownership of the target object and subsequently modify its DACL.",
        remediation="Revoke WriteOwner permission from the target object's DACL.",
    ),
    EdgeType.ADD_MEMBER: EdgeMetadata(
        edge_type=EdgeType.ADD_MEMBER,
        category=EdgeCategory.ACL,
        severity=Severity.HIGH,
        description="Principal has WriteProperty on the 'member' attribute and can add arbitrary accounts to the target group.",
        remediation="Remove WriteProperty (member) ACE or move group management into an authorized Tier-0/Tier-1 workflow.",
    ),
    EdgeType.FORCE_CHANGE_PASSWORD: EdgeMetadata(
        edge_type=EdgeType.FORCE_CHANGE_PASSWORD,
        category=EdgeCategory.ACL,
        severity=Severity.HIGH,
        description="Principal holds the User-Force-Change-Password extended right and can reset the target account's password.",
        remediation="Ensure helpdesk password-reset delegation only applies to Tier-2 OUs and never to Tier-0/Tier-1 accounts.",
    ),
    EdgeType.ALL_EXTENDED_RIGHTS: EdgeMetadata(
        edge_type=EdgeType.ALL_EXTENDED_RIGHTS,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal holds AllExtendedRights on the target, including password reset or directory replication depending on object class.",
        remediation="Revoke AllExtendedRights and grant only specific, required extended rights.",
    ),
    EdgeType.DCSYNC: EdgeMetadata(
        edge_type=EdgeType.DCSYNC,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal has directory replication rights (DS-Replication-Get-Changes & Get-Changes-All) on the domain root.",
        remediation="Immediately revoke replication ACEs from non-Domain Controller accounts on the domain root object.",
    ),
    EdgeType.WRITE_KEY_CREDENTIAL_LINK: EdgeMetadata(
        edge_type=EdgeType.WRITE_KEY_CREDENTIAL_LINK,
        category=EdgeCategory.ACL,
        severity=Severity.CRITICAL,
        description="Principal can write msDS-KeyCredentialLink on the target, enabling certificate-based impersonation.",
        remediation="Revoke WriteProperty on msDS-KeyCredentialLink from non-Tier-0 principals.",
    ),
    EdgeType.GPLINK: EdgeMetadata(
        edge_type=EdgeType.GPLINK,
        category=EdgeCategory.GPO,
        severity=Severity.MEDIUM,
        is_structural=True,
        description="Configured policy link. Applicability requires separate evidence.",
        remediation="Ensure GPOs linked to sensitive OUs or the Domain root are strictly controlled by Tier-0 administrators.",
    ),
    EdgeType.CONTAINS: EdgeMetadata(
        edge_type=EdgeType.CONTAINS,
        category=EdgeCategory.HIERARCHY,
        severity=Severity.INFO,
        is_structural=True,
        description="Directory placement only. This relationship grants no permissions by itself.",
        remediation="Segregate Tier-0, Tier-1, and Tier-2 objects into separate Organizational Units with blocked/audited inheritance.",
    ),
    EdgeType.CAN_EDIT_GPO: EdgeMetadata(
        edge_type=EdgeType.CAN_EDIT_GPO,
        category=EdgeCategory.GPO,
        severity=Severity.HIGH,
        description="Reported GPO editing rights. Verify scope, filtering and policy results separately.",
        remediation="Restrict GPO edit permissions (AD DACL and SYSVOL NTFS ACL) to administrators of the highest tier the GPO affects.",
    ),
    EdgeType.ADMIN_TO: EdgeMetadata(
        edge_type=EdgeType.ADMIN_TO,
        category=EdgeCategory.LOCAL_ADMIN,
        severity=Severity.HIGH,
        description="Principal has local Administrator rights on the target computer.",
        remediation="Enforce AD tiering: remove Tier-2/cross-tier principals from local Administrators and deploy LAPS.",
    ),
    EdgeType.CAN_RDP: EdgeMetadata(
        edge_type=EdgeType.CAN_RDP,
        category=EdgeCategory.LOCAL_ADMIN,
        severity=Severity.LOW,
        description="Principal is permitted to open Remote Desktop sessions on the target host.",
        remediation="Restrict Remote Desktop Users group membership and enforce Restricted Admin / jump hosts for privileged tiers.",
    ),
    EdgeType.CAN_PSREMOTE: EdgeMetadata(
        edge_type=EdgeType.CAN_PSREMOTE,
        category=EdgeCategory.LOCAL_ADMIN,
        severity=Severity.MEDIUM,
        description="Principal is permitted to invoke PowerShell Remoting (WinRM) on the target host.",
        remediation="Restrict Remote Management Users membership and audit WinRM ACLs.",
    ),
    EdgeType.ALLOWED_TO_DELEGATE: EdgeMetadata(
        edge_type=EdgeType.ALLOWED_TO_DELEGATE,
        category=EdgeCategory.DELEGATION,
        severity=Severity.HIGH,
        description="Principal is configured with Kerberos Constrained Delegation (msDS-AllowedToDelegateTo) to the target.",
        remediation="Audit Kerberos delegation targets, remove protocol transition if unneeded, and mark Tier-0 accounts 'Account is sensitive and cannot be delegated'.",
    ),
    EdgeType.ALLOWED_TO_ACT: EdgeMetadata(
        edge_type=EdgeType.ALLOWED_TO_ACT,
        category=EdgeCategory.DELEGATION,
        severity=Severity.HIGH,
        description="Principal is listed in msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD) on the target computer.",
        remediation="Clear unauthorized principals from msDS-AllowedToActOnBehalfOfOtherIdentity on the target computer object.",
    ),
    EdgeType.UNCONSTRAINED_DELEGATION: EdgeMetadata(
        edge_type=EdgeType.UNCONSTRAINED_DELEGATION,
        category=EdgeCategory.DELEGATION,
        severity=Severity.CRITICAL,
        description="Computer is trusted for Kerberos Unconstrained Delegation and caches TGTs of authenticating users.",
        remediation="Disable TRUSTED_FOR_DELEGATION on all non-Domain Controller hosts and migrate to constrained delegation.",
    ),
    EdgeType.ENROLLS_IN: EdgeMetadata(
        edge_type=EdgeType.ENROLLS_IN,
        category=EdgeCategory.ADCS,
        severity=Severity.MEDIUM,
        description="Principal has Enroll or AutoEnroll rights on the target ADCS Certificate Template.",
        remediation="Restrict enrollment permissions on authentication certificate templates to authorized computer/user groups.",
    ),
    EdgeType.ESC1_CONTROL: EdgeMetadata(
        edge_type=EdgeType.ESC1_CONTROL,
        category=EdgeCategory.ADCS,
        severity=Severity.CRITICAL,
        description="Misconfigured ADCS template permits enrollee-supplied Subject Alternative Name (SAN) with Client Authentication and no manager approval.",
        remediation="Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or require CA Manager Approval on the certificate template.",
        reference="SpecterOps Certified Pre-Owned (ESC1) & Microsoft ADCS Hardening",
    ),
    EdgeType.FULL_ACCESS_MAILBOX: EdgeMetadata(
        edge_type=EdgeType.FULL_ACCESS_MAILBOX,
        category=EdgeCategory.EXCHANGE,
        severity=Severity.HIGH,
        description="Reported Full Access delegation. This alone does not establish sending rights.",
        remediation="Verify the Full Access grant, inheritance and business approval with the mailbox owner.",
    ),
    EdgeType.WRITE_EXCHANGE_PERMISSIONS: EdgeMetadata(
        edge_type=EdgeType.WRITE_EXCHANGE_PERMISSIONS,
        category=EdgeCategory.EXCHANGE,
        severity=Severity.CRITICAL,
        description="Reported Exchange administration rights. Mailbox content access is unverified.",
        remediation="Verify the administrative role and its assignment scope separately from mailbox delegation.",
    ),
}


def get_edge_metadata(edge_type: EdgeType) -> EdgeMetadata:
    return EDGE_CATALOG[edge_type]


class ADNode(BaseModel):
    id: str = Field(..., description="Unique node identifier (SID, GUID, or canonical key)")
    name: str = Field(..., description="Display name (e.g. 'Domain Admins', 'jdoe')")
    node_type: NodeType
    domain: str = Field(default="CORP.LOCAL")
    distinguished_name: str = Field(default="")
    sid: str | None = Field(default=None)
    tier: Tier = Field(default=Tier.TIER_2)
    high_value: bool = Field(default=False)
    enabled: bool = Field(default=True)
    ou: str | None = Field(default=None)
    description: str = Field(default="")
    properties: dict[str, Any] = Field(default_factory=dict)


    @field_validator("properties", mode="before")
    @classmethod
    def normalize_properties(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        props = dict(value)
        for alias, key in {
            "hasspn": "has_spn", "dontreqpreauth": "dont_req_preauth",
            "unconstraineddelegation": "unconstrained_delegation", "isdc": "is_dc",
            "securityenabled": "security_enabled",
        }.items():
            if alias in props:
                props.setdefault(key, props[alias])
        return props


class ADEdge(BaseModel):
    id: str = Field(..., description="Unique edge identifier")
    source: str = Field(..., description="Source node ID")
    target: str = Field(..., description="Target node ID")
    edge_type: EdgeType
    is_inherited: bool = Field(default=False)
    properties: dict[str, Any] = Field(default_factory=dict)

    @property
    def metadata(self) -> EdgeMetadata:
        return EDGE_CATALOG[self.edge_type]


class SnapshotMeta(BaseModel):
    id: str
    name: str
    domain: str
    source_format: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    node_count: int = 0
    edge_count: int = 0
    description: str = ""


class ControlGraphData(BaseModel):
    nodes: list[ADNode]
    edges: list[ADEdge]
    meta: dict[str, Any] = Field(default_factory=dict)


class ControlPath(BaseModel):
    nodes: list[str]
    edges: list[str]
    length: int
    source_name: str
    target_name: str
    max_severity: Severity
    edge_types: list[EdgeType]


class AuditFinding(BaseModel):
    id: str
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    remediation: str
    reference: str = "ANSSI Active Directory Security Recommendations & Microsoft AD Tiering Model"
    affected_nodes: list[str] = Field(default_factory=list)
    affected_edges: list[str] = Field(default_factory=list)
    count: int = 0


class Chokepoint(BaseModel):
    edge_id: str
    source_id: str
    source_name: str
    source_type: NodeType
    source_tier: Tier
    target_id: str
    target_name: str
    target_type: NodeType
    target_tier: Tier
    edge_type: EdgeType
    severity: Severity
    paths_broken: int
    principals_disconnected: int
    impact_percent: float
    remediation: str


class Coverage(BaseModel):
    status: str
    evidence: list[str]
    skipped_rules: list[str]
    unresolved_references: int
    limitations: list[str]


class GraphSummary(BaseModel):
    snapshot: SnapshotMeta
    coverage: Coverage
    health_score: int | None
    grade: str | None
    total_nodes: int
    total_edges: int
    nodes_by_type: dict[str, int]
    nodes_by_tier: dict[str, int]
    edges_by_category: dict[str, int]
    tier0_count: int
    non_tier0_controlling_tier0: int
    total_non_tier0_principals: int
    exposure_percent: float
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int


class WhatIfResult(BaseModel):
    removed_edge_ids: list[str]
    before_exposed_principals: int
    after_exposed_principals: int
    principals_remediated: int
    reduction_percent: float
    before_health_score: int | None
    after_health_score: int | None
    remaining_paths_sample: list[ControlPath] = Field(default_factory=list)
