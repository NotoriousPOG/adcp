"""Clean, focused Active Directory demo dataset (CORP.LOCAL, 16 nodes, 18 edges) for ADCP v2."""

from __future__ import annotations

from adcp.models import ADEdge, ADNode, EdgeType, NodeType, Tier


def build_sample_dataset() -> tuple[str, list[ADNode], list[ADEdge]]:
    """Build a concise 16-node Active Directory control graph illustrating 4 core audit scenarios."""
    domain = "CORP.LOCAL"
    sid_prefix = "S-1-5-21-3849201122-1948273611-847291044"

    nodes: list[ADNode] = [
        # --- TIER 0 ---
        ADNode(
            id="dom-corp",
            name="CORP.LOCAL",
            node_type=NodeType.DOMAIN,
            domain=domain,
            distinguished_name="DC=corp,DC=local",
            sid=sid_prefix,
            tier=Tier.TIER_0,
            high_value=True,
            description="Root Active Directory domain",
            properties={"functional_level": "Windows Server 2022"},
        ),
        ADNode(
            id="grp-domain-admins",
            name="Domain Admins",
            node_type=NodeType.GROUP,
            domain=domain,
            distinguished_name="CN=Domain Admins,CN=Users,DC=corp,DC=local",
            sid=f"{sid_prefix}-512",
            tier=Tier.TIER_0,
            high_value=True,
            description="Designated domain administrators (Tier 0)",
            properties={"admin_count": 1},
        ),
        ADNode(
            id="grp-backup-ops",
            name="Backup Operators",
            node_type=NodeType.GROUP,
            domain=domain,
            distinguished_name="CN=Backup Operators,CN=Builtin,DC=corp,DC=local",
            sid="S-1-5-32-551",
            tier=Tier.TIER_0,
            high_value=True,
            description="Built-in group with backup privileges on Domain Controllers",
            properties={"admin_count": 1},
        ),
        ADNode(
            id="cmp-dc01",
            name="DC01.CORP.LOCAL",
            node_type=NodeType.COMPUTER,
            domain=domain,
            distinguished_name="CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
            sid=f"{sid_prefix}-1000",
            tier=Tier.TIER_0,
            high_value=True,
            description="Primary Domain Controller",
            properties={"os": "Windows Server 2022", "is_dc": True},
        ),
        ADNode(
            id="gpo-default-domain",
            name="Default Domain Policy",
            node_type=NodeType.GPO,
            domain=domain,
            distinguished_name="CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=corp,DC=local",
            tier=Tier.TIER_0,
            high_value=True,
            description="GPO applied across CORP.LOCAL",
        ),
        ADNode(
            id="cert-esc1-web",
            name="Corp-WebAuth-Legacy",
            node_type=NodeType.CERT_TEMPLATE,
            domain=domain,
            distinguished_name="CN=Corp-WebAuth-Legacy,CN=Certificate Templates,CN=Public Key Services,CN=Configuration,DC=corp,DC=local",
            tier=Tier.TIER_0,
            high_value=True,
            description="Legacy ADCS template allowing enrollee-supplied SAN with Client Authentication EKU",
            properties={"enrollee_supplies_subject": True, "client_auth_eku": True, "manager_approval": False},
        ),
        ADNode(
            id="usr-adm-alice",
            name="adm_alice",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=adm_alice,OU=Tier0,DC=corp,DC=local",
            sid=f"{sid_prefix}-1105",
            tier=Tier.TIER_0,
            high_value=True,
            description="Dedicated Tier-0 administrator",
            properties={"admin_count": 1, "protected_user": True},
        ),
        # --- TIER 1 ---
        ADNode(
            id="usr-svc-deploy",
            name="svc_deploy",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=svc_deploy,OU=ServiceAccounts,DC=corp,DC=local",
            sid=f"{sid_prefix}-2211",
            tier=Tier.TIER_1,
            description="Endpoint deployment service account",
            properties={"has_spn": True},
        ),
        ADNode(
            id="usr-svc-sync",
            name="svc_sync",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=svc_sync,OU=ServiceAccounts,DC=corp,DC=local",
            sid=f"{sid_prefix}-2213",
            tier=Tier.TIER_1,
            description="Legacy directory sync service account (still enabled)",
            properties={"pwd_never_expires": True},
        ),
        ADNode(
            id="mbx-ceo",
            name="CEO Mailbox (ceo@corp.local)",
            node_type=NodeType.MAILBOX,
            domain=domain,
            distinguished_name="CN=Jean Martin,OU=Executives,DC=corp,DC=local",
            tier=Tier.TIER_1,
            high_value=True,
            description="Executive Exchange mailbox",
            properties={"owner_id": "usr-ceo", "email": "ceo@corp.local"},
        ),
        # --- TIER 2 ---
        ADNode(
            id="grp-helpdesk",
            name="Helpdesk",
            node_type=NodeType.GROUP,
            domain=domain,
            distinguished_name="CN=Helpdesk,OU=Helpdesk,DC=corp,DC=local",
            sid=f"{sid_prefix}-3101",
            tier=Tier.TIER_2,
            description="IT support desk group",
        ),
        ADNode(
            id="grp-developers",
            name="Developers",
            node_type=NodeType.GROUP,
            domain=domain,
            distinguished_name="CN=Developers,OU=Engineering,DC=corp,DC=local",
            sid=f"{sid_prefix}-3103",
            tier=Tier.TIER_2,
            description="Software engineering group",
        ),
        ADNode(
            id="usr-hd-marc",
            name="m.dubois",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=Marc Dubois,OU=Helpdesk,DC=corp,DC=local",
            sid=f"{sid_prefix}-3204",
            tier=Tier.TIER_2,
            description="Helpdesk technician",
        ),
        ADNode(
            id="usr-dev-elena",
            name="e.chen",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=Elena Chen,OU=Engineering,DC=corp,DC=local",
            sid=f"{sid_prefix}-3202",
            tier=Tier.TIER_2,
            description="Software engineer",
        ),
        ADNode(
            id="usr-contractor",
            name="k.novak",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=Karel Novak,OU=Contractors,DC=corp,DC=local",
            sid=f"{sid_prefix}-3207",
            tier=Tier.TIER_2,
            description="External consultant (legacy ownership not cleaned up)",
        ),
        ADNode(
            id="usr-ceo",
            name="j.martin",
            node_type=NodeType.USER,
            domain=domain,
            distinguished_name="CN=Jean Martin,OU=Executives,DC=corp,DC=local",
            sid=f"{sid_prefix}-3201",
            tier=Tier.TIER_2,
            high_value=True,
            description="Chief Executive Officer",
        ),
    ]

    raw_edges: list[tuple[str, str, EdgeType, bool, dict]] = [
        # Legitimate Tier-0 baseline
        ("usr-adm-alice", "grp-domain-admins", EdgeType.MEMBER_OF, False, {}),
        ("grp-domain-admins", "dom-corp", EdgeType.GENERIC_ALL, False, {"note": "Expected Tier-0 control"}),
        ("grp-domain-admins", "cmp-dc01", EdgeType.ADMIN_TO, False, {}),
        ("grp-backup-ops", "cmp-dc01", EdgeType.ADMIN_TO, False, {"note": "SeBackupPrivilege on DC"}),
        ("gpo-default-domain", "dom-corp", EdgeType.GPLINK, False, {"enforced": True}),
        ("dom-corp", "cmp-dc01", EdgeType.CONTAINS, False, {}),
        # Legitimate mailbox owner & standard group memberships
        ("usr-ceo", "mbx-ceo", EdgeType.FULL_ACCESS_MAILBOX, False, {"note": "Mailbox owner"}),
        ("usr-hd-marc", "grp-helpdesk", EdgeType.MEMBER_OF, False, {}),
        ("usr-dev-elena", "grp-developers", EdgeType.MEMBER_OF, False, {}),
        # Finding 1 (GPO + Password Reset chain): Helpdesk -> svc_deploy -> Default Domain Policy -> CORP.LOCAL
        ("grp-helpdesk", "usr-svc-deploy", EdgeType.FORCE_CHANGE_PASSWORD, True, {"note": "Inherited Helpdesk OU delegation"}),
        ("usr-svc-deploy", "gpo-default-domain", EdgeType.CAN_EDIT_GPO, False, {"note": "Legacy GPO edit permission"}),
        # Finding 2 (ADCS ESC1): Developers -> Corp-WebAuth-Legacy -> Domain Admins
        ("grp-developers", "cert-esc1-web", EdgeType.ENROLLS_IN, False, {}),
        ("cert-esc1-web", "grp-domain-admins", EdgeType.ESC1_CONTROL, False, {"note": "Enrollee-supplied SAN + ClientAuth EKU"}),
        # Finding 3 (Direct Tier-0 Owner): Contractor owns Backup Operators -> DC01
        ("usr-contractor", "grp-backup-ops", EdgeType.OWNS, False, {"note": "Leftover owner from migration project"}),
        # Finding 4 (Stale DCSync): Legacy sync account still replicates CORP.LOCAL
        ("usr-svc-sync", "dom-corp", EdgeType.DCSYNC, False, {"note": "Legacy directory sync rights never revoked"}),
        # Finding 5 (Executive Mailbox): Helpdesk still has FullAccess on CEO Mailbox
        ("grp-helpdesk", "mbx-ceo", EdgeType.FULL_ACCESS_MAILBOX, False, {"note": "Temporary support ticket never revoked"}),
    ]

    edges: list[ADEdge] = [
        ADEdge(
            id=f"edge-{idx:03d}",
            source=src,
            target=tgt,
            edge_type=etype,
            is_inherited=inherited,
            properties=props,
        )
        for idx, (src, tgt, etype, inherited, props) in enumerate(raw_edges, start=1)
    ]
    return domain, nodes, edges
