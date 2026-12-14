"""Multi-format importers: ADCP JSON, ANSSI/Neo4j CSV, LDIF, BloodHound JSON, and ZIP bundles."""

from __future__ import annotations

import base64
import csv
import io
import json
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any

from adcp.importers.security_descriptor import parse_security_descriptor, parse_sid
from adcp.models import ADEdge, ADNode, EdgeType, NodeType, Tier
from adcp.snapshot_csv import is_snapshot_csv, read_snapshot_csv

MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB guardrail

CSV_TEMPLATE_CONTENT = """source,target,relation,source_type,target_type,domain,inherited
j.doe,Helpdesk L1,MEMBER_OF,User,Group,CORP.LOCAL,false
Helpdesk L1,svc_backup,FORCE_CHANGE_PASSWORD,Group,User,CORP.LOCAL,true
svc_backup,DC01.CORP.LOCAL,ALLOWED_TO_DELEGATE,User,Computer,CORP.LOCAL,false
Developers,Corp-WebAuth-Legacy,ENROLLS_IN,Group,CertTemplate,CORP.LOCAL,false
Corp-WebAuth-Legacy,Domain Admins,ESC1_CONTROL,CertTemplate,Group,CORP.LOCAL,false
Domain Admins,CORP.LOCAL,GENERIC_ALL,Group,Domain,CORP.LOCAL,false
"""

# Well-known Tier-0 RIDs and group names
TIER0_RIDS = {"512", "516", "518", "519", "526", "527", "544", "548", "549", "550", "551"}
TIER0_NAME_HINTS = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
    "server operators",
    "print operators",
    "domain controllers",
    "enterprise key admins",
    "key admins",
    "dnsadmins",
}

BH_RIGHT_MAP: dict[str, EdgeType] = {
    "GenericAll": EdgeType.GENERIC_ALL,
    "GenericWrite": EdgeType.GENERIC_WRITE,
    "WriteDacl": EdgeType.WRITE_DACL,
    "WriteOwner": EdgeType.WRITE_OWNER,
    "Owns": EdgeType.OWNS,
    "AddMember": EdgeType.ADD_MEMBER,
    "AddSelf": EdgeType.ADD_MEMBER,
    "ForceChangePassword": EdgeType.FORCE_CHANGE_PASSWORD,
    "AllExtendedRights": EdgeType.ALL_EXTENDED_RIGHTS,
    "DCSync": EdgeType.DCSYNC,
    "AddKeyCredentialLink": EdgeType.WRITE_KEY_CREDENTIAL_LINK,
    "AdminTo": EdgeType.ADMIN_TO,
    "CanRDP": EdgeType.CAN_RDP,
    "CanPSRemote": EdgeType.CAN_PSREMOTE,
    "AllowedToDelegate": EdgeType.ALLOWED_TO_DELEGATE,
    "AllowedToAct": EdgeType.ALLOWED_TO_ACT,
    "Enroll": EdgeType.ENROLLS_IN,
    "MemberOf": EdgeType.MEMBER_OF,
    "GPLink": EdgeType.GPLINK,
    "Contains": EdgeType.CONTAINS,
}

ANSSI_REL_MAP: dict[str, EdgeType] = {
    "MEMBER_OF": EdgeType.MEMBER_OF,
    "MEMBEROF": EdgeType.MEMBER_OF,
    "GROUP_MEMBER": EdgeType.MEMBER_OF,
    "OWNER": EdgeType.OWNS,
    "OWNS": EdgeType.OWNS,
    "GENERIC_ALL": EdgeType.GENERIC_ALL,
    "GENERICALL": EdgeType.GENERIC_ALL,
    "FULL_CONTROL": EdgeType.GENERIC_ALL,
    "GENERIC_WRITE": EdgeType.GENERIC_WRITE,
    "GENERICWRITE": EdgeType.GENERIC_WRITE,
    "WRITE_DACL": EdgeType.WRITE_DACL,
    "WRITEDACL": EdgeType.WRITE_DACL,
    "WRITE_OWNER": EdgeType.WRITE_OWNER,
    "WRITEOWNER": EdgeType.WRITE_OWNER,
    "WRITE_MEMBER": EdgeType.ADD_MEMBER,
    "ADD_MEMBER": EdgeType.ADD_MEMBER,
    "ADDMEMBER": EdgeType.ADD_MEMBER,
    "FORCE_CHANGE_PASSWORD": EdgeType.FORCE_CHANGE_PASSWORD,
    "FORCECHANGEPASSWORD": EdgeType.FORCE_CHANGE_PASSWORD,
    "RESET_PASSWORD": EdgeType.FORCE_CHANGE_PASSWORD,
    "ALL_EXTENDED_RIGHTS": EdgeType.ALL_EXTENDED_RIGHTS,
    "ALLEXTENDEDRIGHTS": EdgeType.ALL_EXTENDED_RIGHTS,
    "DCSYNC": EdgeType.DCSYNC,
    "WRITE_KEY_CREDENTIAL_LINK": EdgeType.WRITE_KEY_CREDENTIAL_LINK,
    "ADDKEYCREDENTIALLINK": EdgeType.WRITE_KEY_CREDENTIAL_LINK,
    "GPLINK": EdgeType.GPLINK,
    "GP_LINK": EdgeType.GPLINK,
    "CONTAINS": EdgeType.CONTAINS,
    "CAN_EDIT_GPO": EdgeType.CAN_EDIT_GPO,
    "EDIT_GPO": EdgeType.CAN_EDIT_GPO,
    "ADMIN_TO": EdgeType.ADMIN_TO,
    "ADMINTO": EdgeType.ADMIN_TO,
    "LOCAL_ADMIN": EdgeType.ADMIN_TO,
    "CAN_RDP": EdgeType.CAN_RDP,
    "CAN_PSREMOTE": EdgeType.CAN_PSREMOTE,
    "ALLOWED_TO_DELEGATE": EdgeType.ALLOWED_TO_DELEGATE,
    "ALLOWEDTODELEGATE": EdgeType.ALLOWED_TO_DELEGATE,
    "ALLOWED_TO_ACT": EdgeType.ALLOWED_TO_ACT,
    "ALLOWEDTOACT": EdgeType.ALLOWED_TO_ACT,
    "UNCONSTRAINED_DELEGATION": EdgeType.UNCONSTRAINED_DELEGATION,
    "ENROLLS_IN": EdgeType.ENROLLS_IN,
    "ENROLL": EdgeType.ENROLLS_IN,
    "ESC1_CONTROL": EdgeType.ESC1_CONTROL,
    "FULL_ACCESS_MAILBOX": EdgeType.FULL_ACCESS_MAILBOX,
    "MAILBOX_FULL_ACCESS": EdgeType.FULL_ACCESS_MAILBOX,
    "WRITE_EXCHANGE_PERMISSIONS": EdgeType.WRITE_EXCHANGE_PERMISSIONS,
}

# Column aliases for flexible CSV parsing (standard, ANSSI, and Neo4j bulk-import CSVs)
SRC_COL_ALIASES = ("source", "src", "from", "start", "start_id", ":start_id", "source_id", "principal", "trustee")
TGT_COL_ALIASES = ("target", "dst", "to", "end", "end_id", ":end_id", "target_id", "object", "destination")
REL_COL_ALIASES = ("relation", "edge_type", "type", ":type", "label", "right", "rightname", "permission")
NODE_ID_ALIASES = ("id", "id:id", ":id", "node_id", "objectid", "objectidentifier", "sid", "objectsid", "samaccountname", "name")


def directory_properties(guid: bytes | str | None, group_type: Any) -> dict[str, Any]:
    props: dict[str, Any] = {"tier_source": "inferred", "membership_coverage": "partial"}
    if guid:
        value = uuid.UUID(bytes_le=guid) if isinstance(guid, bytes) else uuid.UUID(guid)
        props["objectGUID"] = str(value)
    if group_type is not None and group_type != "":
        props["security_enabled"] = bool(int(group_type) & 0x80000000)
    return props


def unresolved(node: ADNode) -> None:
    node.properties["unresolved_references"] = node.properties.get("unresolved_references", 0) + 1


def _infer_tier(
    name: str,
    node_type: NodeType,
    sid: str | None = None,
    props: dict[str, Any] | None = None,
) -> tuple[Tier, bool]:
    props = props or {}
    if props.get("is_dc") is True:
        return Tier.TIER_0, True
    if node_type == NodeType.DOMAIN:
        return Tier.TIER_0, True
    if sid and "-" in sid:
        rid = sid.rsplit("-", 1)[-1]
        if rid in TIER0_RIDS:
            return Tier.TIER_0, True
    lower_name = name.lower().split("@")[0]
    if lower_name in TIER0_NAME_HINTS or "domain controllers" in lower_name:
        return Tier.TIER_0, True
    if node_type == NodeType.CERT_TEMPLATE:
        return Tier.UNKNOWN, True
    if node_type == NodeType.MAILBOX:
        return Tier.TIER_1, True
    if node_type == NodeType.COMPUTER and any(tok in lower_name for tok in ("srv", "dc", "exch", "sql", "pki")):
        return Tier.TIER_1, False
    return Tier.TIER_2, False


def _detect_csv_delimiter(sample_text: str) -> str:
    first_lines = "\n".join(sample_text.splitlines()[:10])
    if not first_lines.strip():
        return ","
    try:
        dialect = csv.Sniffer().sniff(first_lines, delimiters=",;\t|")
        return dialect.delimiter
    except csv.Error:
        header = first_lines.splitlines()[0]
        counts = {d: header.count(d) for d in (",", ";", "\t")}
        best = max(counts, key=lambda k: counts[k])
        return best if counts[best] > 0 else ","


def _norm_header(header: str) -> str:
    return header.strip().lstrip("\ufeff").lower()


def _pick(row: dict[str, str], aliases: tuple[str, ...]) -> str:
    for key in aliases:
        val = row.get(key)
        if val:
            return val
    return ""


def detect_format(filename: str, content: bytes) -> str:
    ext = Path(filename).suffix.lower()
    if ext == ".zip":
        return "zip"
    if ext in {".ldif", ".ldf"}:
        return "ldif"
    if ext in {".csv", ".tsv"}:
        return "csv"
    if ext == ".json":
        try:
            obj = json.loads(content.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return "json"
        if isinstance(obj, dict) and "meta" in obj and "data" in obj:
            return "bloodhound"
        return "json"
    head = content[:256].decode("utf-8", errors="ignore").lstrip()
    if head.startswith("{") or head.startswith("["):
        return "bloodhound" if '"meta"' in head and '"data"' in head else "json"
    if head.startswith("dn:"):
        return "ldif"
    return "csv"


def parse_adcp_json(content: bytes) -> tuple[str, list[ADNode], list[ADEdge]]:
    payload = json.loads(content.decode("utf-8"))
    nodes = [ADNode(**n) for n in payload.get("nodes", [])]
    edges = [ADEdge(**e) for e in payload.get("edges", [])]
    if len({node.id for node in nodes}) != len(nodes):
        raise ValueError("Duplicate node ID in ADCP JSON")
    if len({edge.id for edge in edges}) != len(edges):
        raise ValueError("Duplicate edge ID in ADCP JSON")
    domain = payload.get("domain") or (nodes[0].domain if nodes else "UNKNOWN.LOCAL")
    return domain, nodes, edges


def parse_anssi_csv(content: bytes) -> tuple[str, list[ADNode], list[ADEdge]]:
    """Parse ANSSI ADCP, Neo4j bulk-import, or custom AD CSV files.

    Automatically detects comma, semicolon, or tab delimiters and supports:
      1. Relations CSV: source/:START_ID, target/:END_ID, relation/:TYPE, [source_type], [target_type], [domain], [inherited]
      2. Nodes CSV: id/id:ID, name, type/:LABEL, [domain], [dn/distinguished_name], [sid], [tier], [enabled], [description]
    """
    text = content.decode("utf-8-sig", errors="replace")
    if is_snapshot_csv(content):
        return read_snapshot_csv(text)
    delimiter = _detect_csv_delimiter(text)
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    raw_fields = reader.fieldnames or []
    norm_fields = [_norm_header(f) for f in raw_fields if f]
    field_set = set(norm_fields)

    has_edges = any(k in field_set for k in SRC_COL_ALIASES) and any(k in field_set for k in TGT_COL_ALIASES)
    has_nodes_only = not has_edges and any(k in field_set for k in NODE_ID_ALIASES)

    if not has_edges and not has_nodes_only:
        raise ValueError(
            "CSV columns not recognized. "
            f"Detected headers: {', '.join(raw_fields) or '(none)'}. "
            "For relations CSV, include columns: source, target, relation (or :START_ID, :END_ID, :TYPE). "
            "For nodes CSV, include columns: id, name, type (or id:ID, name, :LABEL)."
        )

    nodes_map: dict[str, ADNode] = {}
    edges: list[ADEdge] = []
    domain = "IMPORTED.LOCAL"

    if has_nodes_only:
        for row in reader:
            norm = {_norm_header(k): (v.strip() if v else "") for k, v in row.items() if k}
            nid = _pick(norm, NODE_ID_ALIASES)
            if not nid:
                continue
            dom = norm.get("domain") or domain
            domain = dom
            name = norm.get("name") or norm.get("samaccountname") or norm.get("cn") or nid
            raw_type = norm.get("node_type") or norm.get("type") or norm.get(":label") or norm.get("label") or norm.get("objectclass") or "User"
            # Neo4j :LABEL can be semicolon-separated like "User;Tier0"
            primary_type = raw_type.split(";")[0]
            nt = _parse_node_type(primary_type)
            sid = norm.get("sid") or norm.get("objectsid") or (nid if nid.startswith("S-1-") else None)
            dn = norm.get("distinguished_name") or norm.get("dn") or norm.get("distinguishedname") or ""
            inferred_tier, inferred_hv = _infer_tier(name, nt, sid=sid)
            if norm.get("tier") in {"0", "1", "2"}:
                tier = Tier(int(norm["tier"]))
                hv = tier == Tier.TIER_0 or inferred_hv
            else:
                tier, hv = inferred_tier, inferred_hv
            if norm.get("high_value", "").lower() in {"1", "true", "yes"}:
                hv = True
            enabled = norm.get("enabled", "true").lower() not in {"0", "false", "no"}

            nodes_map[nid] = ADNode(
                id=nid,
                name=name,
                node_type=nt,
                domain=dom,
                distinguished_name=dn,
                sid=sid,
                tier=tier,
                high_value=hv,
                enabled=enabled,
                ou=norm.get("ou") or None,
                description=norm.get("description") or "",
                properties={
                    **directory_properties(norm.get("objectguid"), norm.get("grouptype")),
                    "tier_source": "explicit" if norm.get("tier") in {"0", "1", "2"} else "inferred",
                },
            )
        return domain, list(nodes_map.values()), edges

    # Relations CSV mode
    def _ensure_node(raw_id: str, raw_type: str | None, dom: str) -> ADNode:
        if raw_id in nodes_map:
            return nodes_map[raw_id]
        nt = _parse_node_type(raw_type or "User")
        sid = raw_id if raw_id.startswith("S-1-") else None
        tier, hv = _infer_tier(raw_id, nt, sid=sid)
        node = ADNode(
            id=raw_id,
            name=raw_id,
            properties={"tier_source": "inferred"},
            node_type=nt,
            domain=dom,
            sid=sid,
            tier=tier,
            high_value=hv,
        )
        nodes_map[raw_id] = node
        return node

    for idx, row in enumerate(reader, start=1):
        norm = {_norm_header(k): (v.strip() if v else "") for k, v in row.items() if k}
        dom = norm.get("domain") or domain
        domain = dom

        src = _pick(norm, SRC_COL_ALIASES)
        tgt = _pick(norm, TGT_COL_ALIASES)
        rel = _pick(norm, REL_COL_ALIASES)
        if not src or not tgt or not rel:
            raise ValueError(f"CSV row {reader.line_num}: missing source, target or relation")

        _ensure_node(src, norm.get("source_type") or norm.get("src_type"), dom)
        _ensure_node(tgt, norm.get("target_type") or norm.get("dst_type"), dom)

        rel_key = rel.upper().replace(" ", "_").replace("-", "_")
        edge_type = ANSSI_REL_MAP.get(rel_key)
        if edge_type is None:
            try:
                edge_type = EdgeType(rel_key)
            except ValueError as exc:
                raise ValueError(f"CSV row {reader.line_num}: unsupported relation {rel!r}") from exc

        edges.append(
            ADEdge(
                id=f"csv-edge-{idx}",
                source=src,
                target=tgt,
                edge_type=edge_type,
                is_inherited=(norm.get("inherited") or norm.get("is_inherited") or "").lower()
                in {"1", "true", "yes"},
            )
        )

    return domain, list(nodes_map.values()), edges


def parse_bloodhound_json(content: bytes) -> tuple[str, list[ADNode], list[ADEdge]]:
    """Parse BloodHound v4/v5 JSON collection file (users, groups, computers, domains, GPOs, OUs)."""
    payload = json.loads(content.decode("utf-8"))
    meta = payload.get("meta", {})
    bh_type = str(meta.get("type", "")).lower()
    items = payload.get("data", [])

    type_map = {
        "users": NodeType.USER,
        "groups": NodeType.GROUP,
        "computers": NodeType.COMPUTER,
        "domains": NodeType.DOMAIN,
        "gpos": NodeType.GPO,
        "ous": NodeType.OU,
        "containers": NodeType.CONTAINER,
    }
    default_nt = type_map.get(bh_type, NodeType.USER)

    nodes_map: dict[str, ADNode] = {}
    edges: list[ADEdge] = []
    domain = "IMPORTED.LOCAL"
    edge_seq = 0

    def _placeholder(oid: str, nt: NodeType = NodeType.USER, dom: str = "IMPORTED.LOCAL") -> None:
        if oid not in nodes_map:
            tier, hv = _infer_tier(oid, nt, sid=oid if oid.startswith("S-1-") else None)
            nodes_map[oid] = ADNode(
                id=oid,
                name=oid,
                properties={"placeholder": True, "tier_source": "inferred"},
                node_type=nt,
                domain=dom,
                sid=oid if oid.startswith("S-1-") else None,
                tier=tier,
                high_value=hv,
            )

    for item in items:
        oid = item.get("ObjectIdentifier") or item.get("objectIdentifier")
        if not oid:
            continue
        props = {k.lower(): v for k, v in (item.get("Properties") or {}).items()}
        name = props.get("name") or props.get("samaccountname") or oid
        dom = props.get("domain") or domain
        domain = dom
        tier, hv = _infer_tier(name, default_nt, sid=oid if oid.startswith("S-1-") else None, props=props)

        nodes_map[oid] = ADNode(
            id=oid,
            name=name,
            node_type=default_nt,
            domain=dom,
            distinguished_name=props.get("distinguishedname", ""),
            sid=oid if oid.startswith("S-1-") else None,
            tier=tier,
            high_value=hv or bool(props.get("highvalue")),
            enabled=bool(props.get("enabled", True)),
            description=props.get("description") or "",
            properties={
                **directory_properties(props.get("objectguid"), props.get("grouptype")),
                **{k: v for k, v in props.items() if k in {
                    "admincount", "hasspn", "dontreqpreauth", "unconstraineddelegation",
                    "operatingsystem", "isdc", "securityenabled",
                }},
            },
        )

        for member in item.get("Members", []) or []:
            m_id = member.get("ObjectIdentifier") if isinstance(member, dict) else member
            m_type = _parse_node_type(member.get("ObjectType", "User")) if isinstance(member, dict) else NodeType.USER
            if m_id:
                _placeholder(m_id, m_type, dom)
                edge_seq += 1
                edges.append(ADEdge(id=f"bh-edge-{edge_seq}", source=m_id, target=oid, edge_type=EdgeType.MEMBER_OF))

        for child in item.get("ChildObjects", []) or []:
            c_id = child.get("ObjectIdentifier") if isinstance(child, dict) else child
            c_type = _parse_node_type(child.get("ObjectType", "Computer")) if isinstance(child, dict) else NodeType.COMPUTER
            if c_id:
                _placeholder(c_id, c_type, dom)
                edge_seq += 1
                edges.append(ADEdge(id=f"bh-edge-{edge_seq}", source=oid, target=c_id, edge_type=EdgeType.CONTAINS))

        for link in item.get("Links", []) or []:
            gpo_id = link.get("GUID")
            if gpo_id:
                _placeholder(gpo_id, NodeType.GPO, dom)
                edge_seq += 1
                edges.append(
                    ADEdge(
                        id=f"bh-edge-{edge_seq}",
                        source=gpo_id,
                        target=oid,
                        edge_type=EdgeType.GPLINK,
                        properties={"enforced": bool(link.get("IsEnforced"))},
                    )
                )

        local_admins = item.get("LocalAdmins", {})
        admin_results = local_admins.get("Results", []) if isinstance(local_admins, dict) else local_admins
        for adm in admin_results or []:
            a_id = adm.get("ObjectIdentifier") if isinstance(adm, dict) else adm
            a_type = _parse_node_type(adm.get("ObjectType", "User")) if isinstance(adm, dict) else NodeType.USER
            if a_id:
                _placeholder(a_id, a_type, dom)
                edge_seq += 1
                edges.append(ADEdge(id=f"bh-edge-{edge_seq}", source=a_id, target=oid, edge_type=EdgeType.ADMIN_TO))

        for ace in item.get("Aces", []) or []:
            p_sid = ace.get("PrincipalSID")
            right_name = ace.get("RightName")
            if not p_sid or not right_name:
                continue
            edge_type = BH_RIGHT_MAP.get(right_name)
            if edge_type is None:
                unresolved(nodes_map[oid])
                continue
            p_type = _parse_node_type(ace.get("PrincipalType", "User"))
            _placeholder(p_sid, p_type, dom)
            edge_seq += 1
            edges.append(
                ADEdge(
                    id=f"bh-edge-{edge_seq}",
                    source=p_sid,
                    target=oid,
                    edge_type=edge_type,
                    is_inherited=bool(ace.get("IsInherited", False)),
                )
            )

    return domain, list(nodes_map.values()), edges


def parse_ldif(content: bytes) -> tuple[str, list[ADNode], list[ADEdge]]:
    """Parse standard LDIF export (ldapsearch / ldifde) including binary nTSecurityDescriptor ACLs."""
    text = content.decode("utf-8", errors="replace")
    unfolded = re.sub(r"\r?\n ", "", text)
    blocks = [b.strip() for b in re.split(r"\r?\n\r?\n+", unfolded) if b.strip()]

    entries: list[dict[str, list[Any]]] = []
    for block in blocks:
        attrs: dict[str, list[Any]] = {}
        for line in block.splitlines():
            if not line or line.startswith("#") or ":" not in line:
                continue
            if "::" in line:
                k, v = line.split("::", 1)
                raw_bytes = base64.b64decode(v.strip())
                attrs.setdefault(k.strip().lower(), []).append(raw_bytes)
            else:
                k, v = line.split(":", 1)
                attrs.setdefault(k.strip().lower(), []).append(v.strip())
        if "dn" in attrs:
            entries.append(attrs)

    nodes_by_id: dict[str, ADNode] = {}
    dn_to_id: dict[str, str] = {}
    sid_to_id: dict[str, str] = {}
    domain = "IMPORTED.LOCAL"

    for attrs in entries:
        dn = _as_str(attrs["dn"][0])
        if domain == "IMPORTED.LOCAL" and "dc=" in dn.lower():
            dcs = re.findall(r"dc=([^,]+)", dn, flags=re.IGNORECASE)
            if dcs:
                domain = ".".join(dcs).upper()

        obj_classes = {_as_str(c).lower() for c in attrs.get("objectclass", [])}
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
        elif "pkicertificatetemplate" in obj_classes:
            nt = NodeType.CERT_TEMPLATE
        elif "user" in obj_classes or "person" in obj_classes:
            nt = NodeType.USER
        else:
            nt = NodeType.CONTAINER

        sid: str | None = None
        if "objectsid" in attrs:
            raw_sid = attrs["objectsid"][0]
            if isinstance(raw_sid, bytes):
                try:
                    sid, _ = parse_sid(raw_sid)
                except ValueError:
                    sid = None
            elif isinstance(raw_sid, str) and raw_sid.startswith("S-1-"):
                sid = raw_sid

        name = (
            _first_str(attrs, "samaccountname")
            or _first_str(attrs, "displayname")
            or _first_str(attrs, "cn")
            or _first_str(attrs, "ou")
            or dn
        )
        source = directory_properties(attrs.get("objectguid", [None])[0], _first_str(attrs, "grouptype"))
        node_id = source.get("objectGUID") or sid or dn.lower()
        uac = int(_first_str(attrs, "useraccountcontrol") or "0")
        enabled = not bool(uac & 0x0002)
        unconstrained = bool(uac & 0x00080000) and nt == NodeType.COMPUTER
        dont_req_preauth = bool(uac & 0x00400000)
        is_dc = bool(uac & 0x2000)
        has_spn = "serviceprincipalname" in attrs

        props = {
            **source,
            "acl_evidence": "unverified" if "ntsecuritydescriptor" in attrs else "unavailable",
            "uac": uac,
            "is_dc": is_dc,
            "unconstrained_delegation": unconstrained,
            "dont_req_preauth": dont_req_preauth,
            "has_spn": has_spn,
        }
        tier, hv = _infer_tier(name, nt, sid=sid, props=props)

        if "useraccountcontrol" not in attrs:
            for key in ("uac", "dont_req_preauth", "is_dc", "unconstrained_delegation"):
                props.pop(key)
        node = ADNode(
            id=node_id,
            name=name,
            node_type=nt,
            domain=domain,
            distinguished_name=dn,
            sid=sid,
            tier=tier,
            high_value=hv,
            enabled=enabled,
            description=_first_str(attrs, "description") or "",
            properties=props,
        )
        nodes_by_id[node_id] = node
        dn_to_id[dn.lower()] = node_id
        if sid:
            sid_to_id[sid] = node_id

    edges: list[ADEdge] = []
    edge_seq = 0

    for attrs in entries:
        dn = _as_str(attrs["dn"][0])
        target_id = dn_to_id.get(dn.lower())
        if not target_id:
            continue

        for grp_dn in attrs.get("memberof", []):
            g_id = dn_to_id.get(_as_str(grp_dn).lower())
            if not g_id:
                unresolved(nodes_by_id[target_id])
            if g_id:
                edge_seq += 1
                edges.append(ADEdge(id=f"ldif-edge-{edge_seq}", source=target_id, target=g_id, edge_type=EdgeType.MEMBER_OF))

        for gplink_val in attrs.get("gplink", []):
            for match in re.finditer(r"\[LDAP://([^;]+);(\d+)\]", _as_str(gplink_val), flags=re.IGNORECASE):
                gpo_dn = match.group(1).lower()
                gpo_id = dn_to_id.get(gpo_dn)
                if not gpo_id:
                    unresolved(nodes_by_id[target_id])
                if gpo_id:
                    edge_seq += 1
                    edges.append(
                        ADEdge(
                            id=f"ldif-edge-{edge_seq}",
                            source=gpo_id,
                            target=target_id,
                            edge_type=EdgeType.GPLINK,
                            properties={"flags": int(match.group(2))},
                        )
                    )

        if "," in dn:
            parent_dn = dn.split(",", 1)[1].lower()
            parent_id = dn_to_id.get(parent_dn)
            if parent_id:
                edge_seq += 1
                edges.append(ADEdge(id=f"ldif-edge-{edge_seq}", source=parent_id, target=target_id, edge_type=EdgeType.CONTAINS))

        for sd_raw in attrs.get("ntsecuritydescriptor", []):
            raw_bytes = sd_raw if isinstance(sd_raw, bytes) else base64.b64decode(sd_raw)
            rights = parse_security_descriptor(raw_bytes)
            if not rights:
                nodes_by_id[target_id].properties["acl_evidence"] = "unknown"
            for right in rights:
                src_id = sid_to_id.get(right.trustee_sid)
                if not src_id:
                    unresolved(nodes_by_id[target_id])
                if not src_id or src_id == target_id:
                    continue
                edge_seq += 1
                edges.append(
                    ADEdge(
                        id=f"ldif-edge-{edge_seq}",
                        source=src_id,
                        target=target_id,
                        edge_type=right.edge_type,
                        is_inherited=right.is_inherited,
                    )
                )

    return domain, list(nodes_by_id.values()), edges


def _is_richer_node(candidate: ADNode, existing: ADNode) -> bool:
    """Prefer a node with richer metadata (distinct display name, DN, description, or non-placeholder type)."""
    if bool(candidate.properties.get("placeholder")) != bool(existing.properties.get("placeholder")):
        return not candidate.properties.get("placeholder")
    cand_score = (
        (1 if candidate.name != candidate.id else 0) * 4
        + (1 if candidate.distinguished_name else 0) * 3
        + (1 if candidate.description else 0) * 2
        + (1 if candidate.sid else 0)
        + (1 if candidate.node_type != NodeType.USER else 0)
    )
    exist_score = (
        (1 if existing.name != existing.id else 0) * 4
        + (1 if existing.distinguished_name else 0) * 3
        + (1 if existing.description else 0) * 2
        + (1 if existing.sid else 0)
        + (1 if existing.node_type != NodeType.USER else 0)
    )
    return cand_score > exist_score


def _extract_zip_files(zip_bytes: bytes) -> list[tuple[str, bytes]]:
    supported_exts = {".json", ".csv", ".tsv", ".ldif", ".ldf"}
    extracted: list[tuple[str, bytes]] = []
    total_size = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if name.startswith("__MACOSX/") or Path(name).name.startswith("."):
                continue
            if Path(name).suffix.lower() not in supported_exts:
                continue
            total_size += info.file_size
            if total_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise ValueError("ZIP archive exceeds 100 MB uncompressed safety limit")
            extracted.append((Path(name).name, zf.read(info)))
    if not extracted:
        raise ValueError("ZIP archive contains no supported .csv, .json, or .ldif files")
    return extracted


def import_from_bytes(
    content: bytes,
    filename: str,
    fmt: str = "auto",
) -> tuple[str, str, list[ADNode], list[ADEdge]]:
    """Parse uploaded bytes (including .zip archives) into (resolved_format, domain, nodes, edges)."""
    resolved = detect_format(filename, content) if fmt == "auto" else fmt.lower()
    if resolved == "zip":
        entries = _extract_zip_files(content)
        return import_bundle(entries, fmt="auto")
    if resolved == "json":
        domain, nodes, edges = parse_adcp_json(content)
    elif resolved == "csv":
        domain, nodes, edges = parse_anssi_csv(content)
    elif resolved == "bloodhound":
        domain, nodes, edges = parse_bloodhound_json(content)
    elif resolved == "ldif":
        domain, nodes, edges = parse_ldif(content)
    else:
        raise ValueError(f"Unsupported import format: {resolved}")
    return resolved, domain, nodes, edges


def import_bundle(
    files: list[tuple[str, bytes]],
    fmt: str = "auto",
) -> tuple[str, str, list[ADNode], list[ADEdge]]:
    """Merge multiple files (e.g. nodes.csv + relations.csv, BloodHound JSONs, or ZIP archives)."""
    expanded: list[tuple[str, bytes]] = []
    for fname, data in files:
        if Path(fname).suffix.lower() == ".zip":
            expanded.extend(_extract_zip_files(data))
            if sum(len(body) for _, body in expanded) > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise ValueError("Expanded import exceeds 100 MiB")
        else:
            expanded.append((fname, data))

    if sum(len(data) for _, data in expanded) > MAX_ZIP_UNCOMPRESSED_BYTES:
        raise ValueError("Expanded import exceeds 100 MiB")
    if not expanded:
        raise ValueError("No files provided for import")

    merged_nodes: dict[str, ADNode] = {}
    native_edges: dict[str, ADEdge] = {}
    generated_edges: dict[str, ADEdge] = {}
    detected_formats: set[str] = set()
    domain = "IMPORTED.LOCAL"
    edge_counter = 0

    for fname, data in expanded:
        r_fmt, dom, nodes, edges = import_from_bytes(data, fname, fmt=fmt)
        detected_formats.add(r_fmt)
        if dom and dom != "IMPORTED.LOCAL" and dom != "UNKNOWN.LOCAL":
            domain = dom
        for n in nodes:
            if n.id not in merged_nodes or _is_richer_node(n, merged_nodes[n.id]):
                merged_nodes[n.id] = n
        native = r_fmt == "json" or (r_fmt == "csv" and is_snapshot_csv(data))
        for e in edges:
            if native:
                if native_edges.setdefault(e.id, e) != e:
                    raise ValueError(f"Conflicting native edge ID: {e.id}")
            else:
                key = json.dumps(e.model_dump(exclude={"id"}), sort_keys=True)
                generated_edges.setdefault(key, e)

    # Native IDs take precedence even when a generated relation came first.
    merged_edges = list(native_edges.values())
    for edge in generated_edges.values():
        edge_counter += 1
        while f"imp-edge-{edge_counter:05d}" in native_edges:
            edge_counter += 1
        merged_edges.append(edge.model_copy(update={"id": f"imp-edge-{edge_counter:05d}"}))

    resolved_fmt = next(iter(detected_formats)) if len(detected_formats) == 1 else "bundle"
    # A combined directory export has no single default domain. Keep missing
    # domains unresolved rather than assigning them the last file's domain.
    domains = sorted({n.domain.upper() for n in merged_nodes.values()
                      if n.domain and n.domain.upper() not in {"IMPORTED.LOCAL", "UNKNOWN.LOCAL"}})
    if len(domains) > 1:
        label = ", ".join(domains) if len(expanded) > 1 else domain
        return resolved_fmt, label, list(merged_nodes.values()), merged_edges

    # Normalize node domain if some files lacked a domain column
    final_nodes = [
        n.model_copy(update={"domain": domain}) if n.domain == "IMPORTED.LOCAL" and domain != "IMPORTED.LOCAL" else n
        for n in merged_nodes.values()
    ]
    return resolved_fmt, domain, final_nodes, merged_edges


def import_from_path(
    path: str | Path,
    fmt: str = "auto",
) -> tuple[str, str, list[ADNode], list[ADEdge]]:
    p = Path(path)
    if p.is_dir():
        files = [
            (child.name, child.read_bytes())
            for child in sorted(p.iterdir())
            if child.is_file() and child.suffix.lower() in {".json", ".ldif", ".ldf", ".csv", ".tsv", ".zip"}
        ]
        return import_bundle(files, fmt=fmt)
    return import_from_bytes(p.read_bytes(), p.name, fmt=fmt)


def _parse_node_type(val: str) -> NodeType:
    cleaned = val.strip().lower()
    mapping = {
        "user": NodeType.USER,
        "person": NodeType.USER,
        "group": NodeType.GROUP,
        "computer": NodeType.COMPUTER,
        "host": NodeType.COMPUTER,
        "machine": NodeType.COMPUTER,
        "domain": NodeType.DOMAIN,
        "ou": NodeType.OU,
        "organizationalunit": NodeType.OU,
        "gpo": NodeType.GPO,
        "grouppolicycontainer": NodeType.GPO,
        "container": NodeType.CONTAINER,
        "certtemplate": NodeType.CERT_TEMPLATE,
        "cert_template": NodeType.CERT_TEMPLATE,
        "mailbox": NodeType.MAILBOX,
    }
    return mapping.get(cleaned, NodeType.USER)


def _as_str(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _first_str(attrs: dict[str, list[Any]], key: str) -> str | None:
    vals = attrs.get(key)
    if not vals:
        return None
    return _as_str(vals[0])
