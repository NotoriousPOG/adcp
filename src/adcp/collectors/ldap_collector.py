"""Read-only LDAP/LDAPS Active Directory collector for defensive control-path auditing.

Queries standard directory metadata (objects, group memberships, GPO links,
Kerberos delegation attributes, and nTSecurityDescriptor ACLs) using authorized
auditor credentials. Never modifies AD state.
"""

from __future__ import annotations

import re
import ssl
from typing import Any

from adcp.importers.parsers import _infer_tier, directory_properties, unresolved
from adcp.importers.security_descriptor import parse_security_descriptor, parse_sid
from adcp.models import ADEdge, ADNode, EdgeType, NodeType

# LDAP_SERVER_SD_FLAGS_OID (1.2.840.113556.1.4.801) requesting Owner (0x1) + DACL (0x4) = 0x5
SD_FLAGS_CONTROL_OID = "1.2.840.113556.1.4.801"
SD_FLAGS_OWNER_DACL = b"\x30\x03\x02\x01\x05"

AUDIT_ATTRIBUTES = [
    "distinguishedName",
    "objectClass",
    "objectSid",
    "objectGUID",
    "groupType",
    "sAMAccountName",
    "displayName",
    "cn",
    "ou",
    "description",
    "memberOf",
    "gPLink",
    "userAccountControl",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "nTSecurityDescriptor",
]


def collect_from_ldap(
    *,
    server: str,
    base_dn: str,
    username: str,
    password: str,
    use_ssl: bool = True,
    page_size: int = 500,
    ca_file: str | None = None,
) -> tuple[str, list[ADNode], list[ADEdge]]:
    """Perform a read-only LDAP/LDAPS directory audit collection and build the AD control graph."""
    if not use_ssl or not server or any(c in server for c in "/?#@"):
        raise ValueError("A bare LDAPS hostname is required. Cleartext binds are disabled.")
    if not username.strip() or not password:
        raise ValueError("A non-empty bind identity and password are required")
    try:
        import ldap3
    except ImportError as exc:
        raise RuntimeError(
            "ldap3 is required for live LDAP collection. Install with: uv sync --extra ldap"
        ) from exc

    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=ca_file, sni=server)
    srv = ldap3.Server(server, use_ssl=True, tls=tls, get_info=ldap3.ALL, connect_timeout=10)
    conn = ldap3.Connection(
        srv,
        user=username,
        password=password,
        auto_bind=True,
        read_only=True,
        auto_referrals=False,
        receive_timeout=30,
        raise_exceptions=True,
    )

    dcs = re.findall(r"dc=([^,]+)", base_dn, flags=re.IGNORECASE)
    domain = ".".join(dcs).upper() if dcs else server.upper()

    search_filter = (
        "(|(objectClass=domain)(objectClass=user)(objectClass=group)"
        "(objectClass=computer)(objectClass=organizationalUnit)(objectClass=groupPolicyContainer))"
    )
    controls = [(SD_FLAGS_CONTROL_OID, False, SD_FLAGS_OWNER_DACL)]

    raw_entries: list[dict[str, Any]] = []
    try:
        entry_generator = conn.extend.standard.paged_search(
            search_base=base_dn,
            search_filter=search_filter,
            search_scope=ldap3.SUBTREE,
            attributes=AUDIT_ATTRIBUTES,
            controls=controls,
            paged_size=page_size,
            generator=True,
        )
        for item in entry_generator:
            if item.get("type") == "searchResEntry":
                raw_entries.append(item)
    finally:
        conn.unbind()

    nodes_by_id: dict[str, ADNode] = {}
    dn_to_id: dict[str, str] = {}
    sid_to_id: dict[str, str] = {}

    for item in raw_entries:
        dn = item["dn"]
        raw = item.get("raw_attributes", {})
        attrs = item.get("attributes", {})
        obj_classes = {str(c).lower() for c in attrs.get("objectClass", [])}

        if "domaindns" in obj_classes or "domain" in obj_classes:
            nt = NodeType.DOMAIN
        elif "computer" in obj_classes:
            nt = NodeType.COMPUTER
        elif "group" in obj_classes:
            nt = NodeType.GROUP
        elif "grouppolicycontainer" in obj_classes:
            nt = NodeType.GPO
        elif "organizationalunit" in obj_classes:
            nt = NodeType.OU
        elif "user" in obj_classes:
            nt = NodeType.USER
        else:
            nt = NodeType.CONTAINER

        sid: str | None = None
        raw_sid_list = raw.get("objectSid")
        if raw_sid_list:
            try:
                sid, _ = parse_sid(raw_sid_list[0])
            except ValueError:
                sid = None

        name = (
            attrs.get("sAMAccountName")
            or attrs.get("displayName")
            or attrs.get("cn")
            or attrs.get("ou")
            or dn
        )
        if isinstance(name, list):
            name = str(name[0])
        else:
            name = str(name)

        uac = int(attrs.get("userAccountControl") or 0)
        props = {
            **directory_properties((raw.get("objectGUID") or [None])[0], (raw.get("groupType") or [None])[0]),
            "acl_evidence": "unverified" if raw.get("nTSecurityDescriptor") else "unavailable",
            "uac": uac,
            "is_dc": bool(uac & 0x2000),
            "unconstrained_delegation": bool(uac & 0x00080000) and nt == NodeType.COMPUTER,
            "dont_req_preauth": bool(uac & 0x00400000),
            "has_spn": bool(attrs.get("servicePrincipalName")),
        }
        if not raw.get("userAccountControl"):
            for key in ("uac", "dont_req_preauth", "is_dc", "unconstrained_delegation"):
                props.pop(key)
        tier, hv = _infer_tier(name, nt, sid=sid, props=props)
        node_id = props.get("objectGUID") or sid or dn.lower()

        desc = attrs.get("description") or ""
        if isinstance(desc, list):
            desc = str(desc[0]) if desc else ""

        nodes_by_id[node_id] = ADNode(
            id=node_id,
            name=name,
            node_type=nt,
            domain=domain,
            distinguished_name=dn,
            sid=sid,
            tier=tier,
            high_value=hv,
            enabled=not bool(uac & 0x0002),
            description=str(desc),
            properties=props,
        )
        dn_to_id[dn.lower()] = node_id
        if sid:
            sid_to_id[sid] = node_id

    edges: list[ADEdge] = []
    edge_seq = 0
    for item in raw_entries:
        dn = item["dn"]
        target_id = dn_to_id.get(dn.lower())
        if not target_id:
            continue
        attrs = item.get("attributes", {})
        raw = item.get("raw_attributes", {})

        for grp_dn in attrs.get("memberOf") or []:
            g_id = dn_to_id.get(str(grp_dn).lower())
            if not g_id:
                unresolved(nodes_by_id[target_id])
            if g_id:
                edge_seq += 1
                edges.append(ADEdge(id=f"ldap-edge-{edge_seq}", source=target_id, target=g_id, edge_type=EdgeType.MEMBER_OF))

        gplink_val = attrs.get("gPLink") or ""
        if isinstance(gplink_val, str):
            for match in re.finditer(r"\[LDAP://([^;]+);(\d+)\]", gplink_val, flags=re.IGNORECASE):
                gpo_id = dn_to_id.get(match.group(1).lower())
                if not gpo_id:
                    unresolved(nodes_by_id[target_id])
                if gpo_id:
                    edge_seq += 1
                    edges.append(ADEdge(id=f"ldap-edge-{edge_seq}", source=gpo_id, target=target_id, edge_type=EdgeType.GPLINK, properties={"flags": int(match.group(2))}))

        if "," in dn:
            parent_id = dn_to_id.get(dn.split(",", 1)[1].lower())
            if parent_id:
                edge_seq += 1
                edges.append(ADEdge(id=f"ldap-edge-{edge_seq}", source=parent_id, target=target_id, edge_type=EdgeType.CONTAINS))

        for sd_bytes in raw.get("nTSecurityDescriptor") or []:
            rights = parse_security_descriptor(sd_bytes)
            if not rights:
                nodes_by_id[target_id].properties["acl_evidence"] = "unknown"
            for right in rights:
                src_id = sid_to_id.get(right.trustee_sid)
                if not src_id:
                    unresolved(nodes_by_id[target_id])
                if src_id and src_id != target_id:
                    edge_seq += 1
                    edges.append(
                        ADEdge(
                            id=f"ldap-edge-{edge_seq}",
                            source=src_id,
                            target=target_id,
                            edge_type=right.edge_type,
                            is_inherited=right.is_inherited,
                        )
                    )

    return domain, list(nodes_by_id.values()), edges
