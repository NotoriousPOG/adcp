"""Record which observations the snapshot supports, without asserting effective access."""

from collections.abc import Iterable

from adcp.models import ADEdge, ADNode, Coverage, EdgeCategory, EdgeType, NodeType, Tier


def is_modeled(edge: ADEdge, nodes: dict[str, ADNode]) -> bool:
    if edge.edge_type == EdgeType.CONTAINS:
        return False
    for endpoint in (nodes[edge.source], nodes[edge.target]):
        if endpoint.properties.get("placeholder"):
            return False
        if endpoint.node_type == NodeType.GROUP and endpoint.properties.get("security_enabled") is False:
            return False
    if edge.metadata.category == EdgeCategory.EXCHANGE:
        # ADCP exchange edges represent reported grants only. A denial or an
        # ambiguous marker cannot be used as positive evidence.
        for key, value in edge.properties.items():
            if key.casefold() == "deny" and value is not False:
                return False
            if key.casefold() in {"effect", "accesscontroltype", "access_control_type"} and (
                not isinstance(value, str) or value.casefold() != "allow"
            ):
                return False
        if edge.edge_type == EdgeType.FULL_ACCESS_MAILBOX and nodes[edge.target].node_type != NodeType.MAILBOX:
            return False
    if edge.edge_type == EdgeType.GPLINK:
        # A link records configuration. Only an explicit scope attestation can
        # support an applicability claim. Disabled or malformed links never qualify.
        flags = edge.properties.get("flags", 0)
        return type(flags) is int and flags in (0, 2) and edge.properties.get("policy_applies") is True
    return True


def assess(nodes: Iterable[ADNode], edges: Iterable[ADEdge], modeled: Iterable[ADEdge]) -> Coverage:
    nodes, edges, modeled = list(nodes), list(edges), list(modeled)
    mailbox_ids = {n.id for n in nodes if n.node_type == NodeType.MAILBOX}
    relations = {e.edge_type for e in modeled}
    categories = {e.metadata.category for e in modeled}
    unresolved = 0
    for node in nodes:
        count = node.properties.get("unresolved_references", 0)
        if type(count) is int and count > 0:
            unresolved += count
        unresolved += int(bool(node.properties.get("placeholder")))
    unknown_acl = sum(n.properties.get("acl_evidence") == "unknown" for n in nodes)
    rules = {
        "ADCP-001": EdgeType.DCSYNC in relations,
        "ADCP-002": EdgeType.ESC1_CONTROL in relations,
        "ADCP-003": EdgeCategory.ACL in categories,
        "ADCP-004": EdgeType.GPLINK in relations,
        "ADCP-005": EdgeType.UNCONSTRAINED_DELEGATION in relations or any(
            "unconstrained_delegation" in n.properties for n in nodes if n.node_type == NodeType.COMPUTER
        ),
        "ADCP-006": bool(relations & {EdgeType.ALLOWED_TO_ACT, EdgeType.ALLOWED_TO_DELEGATE}),
        "ADCP-007": any(e.target in mailbox_ids and e.metadata.category == EdgeCategory.EXCHANGE for e in modeled),
        "ADCP-008": EdgeType.ADMIN_TO in relations,
        "ADCP-009": any("dont_req_preauth" in n.properties for n in nodes if n.node_type == NodeType.USER),
    }
    limitations = [
        "Paths model reported relationships. Effective access is unverified.",
        "Membership may omit primary and cross-domain groups. Unknown group types are provisional.",
    ]
    if any(n.tier == Tier.UNKNOWN and n.node_type in {NodeType.USER, NodeType.GROUP, NodeType.COMPUTER}
           for n in nodes):
        limitations.append("Principals with unknown tiers are excluded from lower-tier counts and comparisons.")
    if any(n.properties.get("tier_source") == "inferred" for n in nodes):
        limitations.append("Some tiers were inferred. Review them against the directory owner's classification.")
    if any(n.properties.get("acl_evidence") for n in nodes):
        limitations.append("Descriptor coverage is partial. Missing, denied and unsupported access remains unknown.")
    if unknown_acl:
        limitations.append(f"{unknown_acl} objects have unreadable or unsupported descriptors.")
    if any(e.edge_type == EdgeType.GPLINK for e in edges):
        limitations.append("Only enabled links with supplied applicability evidence enter the model.")
    if mailbox_ids or any(e.metadata.category == EdgeCategory.EXCHANGE for e in edges):
        limitations.append(
            "Exchange grants are supplied assertions. Deny precedence, effective mailbox access "
            "and sending rights are unverified."
        )
        modeled_ids = {m.id for m in modeled}
        if any(e.metadata.category == EdgeCategory.EXCHANGE and e.id not in modeled_ids for e in edges):
            limitations.append("Some Exchange records were retained for review but excluded from analysis.")
    if not rules["ADCP-002"]:
        limitations.append("Certificate template assessment unavailable.")
    else:
        limitations.append("Template classifications are supplied assertions. CA publication was not verified.")
    sufficient = (
        modeled and not unresolved and not unknown_acl and any(n.tier == Tier.TIER_0 for n in nodes)
        and any(n.node_type in {NodeType.USER, NodeType.COMPUTER, NodeType.GROUP}
                and n.tier in {Tier.TIER_1, Tier.TIER_2} for n in nodes)
    )
    if not sufficient:
        limitations.append("Insufficient data for a grade. Check Tier 0 scope, principals, relations and references.")
    return Coverage(
        status="partial" if sufficient else "insufficient",
        evidence=sorted(c.value for c in categories),
        skipped_rules=[key for key, present in rules.items() if not present],
        unresolved_references=unresolved,
        limitations=limitations,
    )
