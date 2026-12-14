"""In-memory graph analysis engine for Active Directory Control Paths."""

from __future__ import annotations

import json
from collections import Counter, defaultdict, deque
from functools import cached_property
from io import BytesIO
from typing import Any, Iterable

import networkx as nx

from adcp.evidence import assess, is_modeled
from adcp.models import (
    EDGE_CATALOG,
    ADEdge,
    ADNode,
    AuditFinding,
    Chokepoint,
    ControlGraphData,
    ControlPath,
    EdgeCategory,
    EdgeType,
    GraphSummary,
    NodeType,
    Severity,
    SnapshotMeta,
    Tier,
    WhatIfResult,
    get_edge_metadata,
)

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

LOWER_TIERS = frozenset({Tier.TIER_1, Tier.TIER_2})

PRINCIPAL_TYPES: set[NodeType] = {
    NodeType.USER,
    NodeType.GROUP,
    NodeType.COMPUTER,
}


class AmbiguousNode(ValueError):
    """More than one record matches the supplied selector."""


class ControlGraphEngine:
    """Fast in-memory NetworkX graph analyzer for Active Directory control relations."""

    def __init__(
        self,
        meta: SnapshotMeta,
        nodes: list[ADNode],
        edges: list[ADEdge],
    ) -> None:
        self.meta = meta
        self.nodes: dict[str, ADNode] = {n.id: n for n in nodes}
        self.edges: dict[str, ADEdge] = {
            e.id: e for e in edges if e.source in self.nodes and e.target in self.nodes
        }
        self.graph: nx.MultiDiGraph = self._build_nx(self.nodes.values(), self.edges.values())

        self.modeled = {eid: edge for eid, edge in self.edges.items() if is_modeled(edge, self.nodes)}
        self.coverage = assess(self.nodes.values(), self.edges.values(), self.modeled.values())

    @cached_property
    def control_graph(self) -> nx.MultiDiGraph:
        if len(self.modeled) == len(self.edges):
            return self.graph
        return self._build_nx(self.nodes.values(), self.modeled.values())

    @staticmethod
    def _build_nx(nodes: Iterable[ADNode], edges: Iterable[ADEdge]) -> nx.MultiDiGraph:
        g = nx.MultiDiGraph()
        for n in nodes:
            g.add_node(n.id, node=n)
        for e in edges:
            g.add_edge(e.source, e.target, key=e.id, edge=e)
        return g

    def _filtered_subgraph_view(
        self,
        *,
        excluded_edge_ids: set[str] | None = None,
        allowed_categories: set[EdgeCategory] | None = None,
        allowed_edge_types: set[EdgeType] | None = None,
    ) -> nx.MultiDiGraph:
        if not excluded_edge_ids and not allowed_categories and not allowed_edge_types:
            return self.control_graph

        g = nx.MultiDiGraph()
        for nid, n in self.nodes.items():
            g.add_node(nid, node=n)
        for eid, e in self.modeled.items():
            if excluded_edge_ids and eid in excluded_edge_ids:
                continue
            if allowed_edge_types and e.edge_type not in allowed_edge_types:
                continue
            if allowed_categories and e.metadata.category not in allowed_categories:
                continue
            g.add_edge(e.source, e.target, key=eid, edge=e)
        return g

    def resolve_node_id(self, query: str) -> str | None:
        """Reject ambiguous selectors instead of depending on import order."""
        if query in self.nodes:
            return query
        key = query.strip().casefold()
        if not key:
            return None
        exact, partial = [], []
        for node in self.nodes.values():
            name = node.name.casefold()
            if name == key or (node.sid and node.sid.casefold() == key):
                exact.append(node.id)
            elif key in name:
                partial.append(node.id)
        matches = exact or partial
        if len(matches) > 1:
            raise AmbiguousNode("Multiple objects match. Select a specific object ID.")
        return matches[0] if matches else None

    @cached_property
    def _ordered_nodes(self) -> list[ADNode]:
        # Engines are immutable snapshots. Sort once across all selector pages.
        return sorted(self.nodes.values(), key=lambda n: (
            int(n.tier.value), not n.high_value, n.name.lower(), n.id,
        ))

    def search_nodes(
        self,
        *,
        query: str = "",
        node_type: NodeType | None = None,
        tier: Tier | None = None,
        high_value_only: bool = False,
        limit: int = 200,
        offset: int = 0,
    ) -> list[ADNode]:
        q = query.strip().lower()
        if not q and node_type is None and tier is None and not high_value_only:
            return self._ordered_nodes[offset:offset + limit]
        results: list[ADNode] = []
        for n in self._ordered_nodes:
            if node_type is not None and n.node_type != node_type:
                continue
            if tier is not None and n.tier != tier:
                continue
            if high_value_only and not n.high_value:
                continue
            if q and (
                q not in n.name.lower()
                and q not in n.distinguished_name.lower()
                and q not in n.id.lower()
                and q not in (n.description or "").lower()
            ):
                continue
            results.append(n)
        return results[offset:offset + limit]

    def get_node_details(self, node_id: str) -> dict:
        if node_id not in self.nodes:
            raise KeyError(f"Node not found: {node_id}")
        node = self.nodes[node_id]
        incoming = [
            {
                "edge": data["edge"].model_dump(),
                "metadata": data["edge"].metadata.model_dump(),
                "source": self.nodes[u].model_dump(),
            }
            for u, _, _, data in self.graph.in_edges(node_id, keys=True, data=True)
        ]
        outgoing = [
            {
                "edge": data["edge"].model_dump(),
                "metadata": data["edge"].metadata.model_dump(),
                "target": self.nodes[v].model_dump(),
            }
            for _, v, _, data in self.graph.out_edges(node_id, keys=True, data=True)
        ]
        # Compute quick forward blast radius count and reverse controller count
        reachable = nx.descendants(self.control_graph, node_id)
        controllers = nx.ancestors(self.control_graph, node_id)
        tier0_reachable = [
            nid for nid in reachable if self.nodes[nid].tier == Tier.TIER_0
        ]
        non_tier0_controllers = [
            nid
            for nid in controllers
            if self.nodes[nid].tier in LOWER_TIERS
            and self.nodes[nid].node_type in PRINCIPAL_TYPES
        ]
        return {
            "node": node.model_dump(),
            "incoming": incoming,
            "outgoing": outgoing,
            "stats": {
                "direct_in": len(incoming),
                "direct_out": len(outgoing),
                "total_controllers": len(controllers),
                "non_tier0_controllers": len(non_tier0_controllers),
                "blast_radius_count": len(reachable),
                "tier0_reachable_count": len(tier0_reachable),
            },
        }

    def who_controls(
        self,
        target_id: str,
        *,
        max_depth: int = 6,
        exclude_tier0_sources: bool = True,
        excluded_edge_ids: set[str] | None = None,
        allowed_categories: set[EdgeCategory] | None = None,
        allowed_edge_types: set[EdgeType] | None = None,
    ) -> ControlGraphData:
        """Classic ANSSI ADCP query: compute the reverse control subgraph toward target_id."""
        if target_id not in self.nodes:
            raise KeyError(f"Target node not found: {target_id}")

        g = self._filtered_subgraph_view(
            excluded_edge_ids=excluded_edge_ids,
            allowed_categories=allowed_categories,
            allowed_edge_types=allowed_edge_types,
        )

        # Reverse BFS from target_id up to max_depth
        visited_depth: dict[str, int] = {target_id: 0}
        queue: deque[str] = deque([target_id])
        collected_edges: dict[str, ADEdge] = {}

        while queue:
            curr = queue.popleft()
            depth = visited_depth[curr]
            if depth >= max_depth:
                continue
            for u, v, eid, data in g.in_edges(curr, keys=True, data=True):
                edge: ADEdge = data["edge"]
                # If excluding Tier-0 sources, skip traversing *through* trusted Tier-0 principals
                # except for the target itself (so non-Tier-0 -> intermediate Tier-0 group -> target still works,
                # OR optionally we prune pure Tier-0 leaves after collecting).
                collected_edges[eid] = edge
                if u not in visited_depth:
                    visited_depth[u] = depth + 1
                    queue.append(u)

        sub_node_ids = set(visited_depth.keys())

        if exclude_tier0_sources:
            # Keep only nodes that lie on a path starting from a NON-Tier-0 principal to target_id
            non_tier0_sources = {
                nid
                for nid in sub_node_ids
                if nid != target_id
                and self.nodes[nid].tier in LOWER_TIERS
                and self.nodes[nid].node_type in PRINCIPAL_TYPES
            }
            sub_g = self._build_nx(
                [self.nodes[nid] for nid in sub_node_ids],
                list(collected_edges.values()),
            )
            keep_nodes: set[str] = {target_id}
            for src in non_tier0_sources:
                if nx.has_path(sub_g, src, target_id):
                    # Collect nodes on shortest and near-shortest paths from src to target
                    try:
                        for path in nx.all_shortest_paths(sub_g, src, target_id):
                            keep_nodes.update(path)
                    except nx.NetworkXNoPath:
                        pass
            sub_node_ids = keep_nodes
            collected_edges = {
                eid: e
                for eid, e in collected_edges.items()
                if e.source in sub_node_ids and e.target in sub_node_ids
            }

        return ControlGraphData(
            nodes=[self.nodes[nid] for nid in sub_node_ids],
            edges=list(collected_edges.values()),
            meta={
                "query_type": "who_controls",
                "target_id": target_id,
                "target_name": self.nodes[target_id].name,
                "max_depth": max_depth,
                "exclude_tier0_sources": exclude_tier0_sources,
                "controller_count": sum(
                    1
                    for nid in sub_node_ids
                    if nid != target_id and self.nodes[nid].node_type in PRINCIPAL_TYPES
                ),
            },
        )

    def blast_radius(
        self,
        source_id: str,
        *,
        max_depth: int = 5,
        excluded_edge_ids: set[str] | None = None,
        allowed_categories: set[EdgeCategory] | None = None,
    ) -> ControlGraphData:
        """Forward control subgraph: everything source_id can reach or control."""
        if source_id not in self.nodes:
            raise KeyError(f"Source node not found: {source_id}")

        g = self._filtered_subgraph_view(
            excluded_edge_ids=excluded_edge_ids,
            allowed_categories=allowed_categories,
        )

        visited_depth: dict[str, int] = {source_id: 0}
        queue: deque[str] = deque([source_id])
        collected_edges: dict[str, ADEdge] = {}

        while queue:
            curr = queue.popleft()
            depth = visited_depth[curr]
            if depth >= max_depth:
                continue
            for u, v, eid, data in g.out_edges(curr, keys=True, data=True):
                collected_edges[eid] = data["edge"]
                if v not in visited_depth:
                    visited_depth[v] = depth + 1
                    queue.append(v)

        sub_node_ids = set(visited_depth.keys())
        tier0_impacted = [
            nid
            for nid in sub_node_ids
            if nid != source_id and self.nodes[nid].tier == Tier.TIER_0
        ]
        return ControlGraphData(
            nodes=[self.nodes[nid] for nid in sub_node_ids],
            edges=list(collected_edges.values()),
            meta={
                "query_type": "blast_radius",
                "source_id": source_id,
                "source_name": self.nodes[source_id].name,
                "max_depth": max_depth,
                "impacted_count": len(sub_node_ids) - 1,
                "tier0_impacted_count": len(tier0_impacted),
            },
        )

    def _path_to_model(self, g: nx.MultiDiGraph, node_seq: list[str]) -> ControlPath:
        edge_ids: list[str] = []
        edge_types: list[EdgeType] = []
        max_sev = Severity.INFO

        for u, v in zip(node_seq, node_seq[1:]):
            edge_dict = g.get_edge_data(u, v) or {}
            # Pick highest-severity edge between u and v for path representation
            best_eid, best_edge = max(
                ((eid, d["edge"]) for eid, d in edge_dict.items()),
                key=lambda item: SEVERITY_ORDER[item[1].metadata.severity],
            )
            edge_ids.append(best_eid)
            edge_types.append(best_edge.edge_type)
            if SEVERITY_ORDER[best_edge.metadata.severity] > SEVERITY_ORDER[max_sev]:
                max_sev = best_edge.metadata.severity

        return ControlPath(
            nodes=node_seq,
            edges=edge_ids,
            length=len(edge_ids),
            source_name=self.nodes[node_seq[0]].name,
            target_name=self.nodes[node_seq[-1]].name,
            max_severity=max_sev,
            edge_types=edge_types,
        )

    def shortest_paths(
        self,
        *,
        source_id: str | None = None,
        target_id: str | None = None,
        to_tier0: bool = False,
        max_depth: int = 8,
        limit: int = 50,
        excluded_edge_ids: set[str] | None = None,
        allowed_categories: set[EdgeCategory] | None = None,
    ) -> tuple[list[ControlPath], ControlGraphData]:
        """Find shortest control paths between nodes or from all non-Tier-0 principals to Tier 0."""
        g = self._filtered_subgraph_view(
            excluded_edge_ids=excluded_edge_ids,
            allowed_categories=allowed_categories,
        )

        paths: list[ControlPath] = []
        if source_id and target_id:
            if source_id not in self.nodes or target_id not in self.nodes:
                raise KeyError("Source or target node not found")
            try:
                for p in nx.all_shortest_paths(g, source_id, target_id):
                    if len(p) - 1 <= max_depth:
                        paths.append(self._path_to_model(g, p))
                    if len(paths) >= limit:
                        break
            except nx.NetworkXNoPath:
                pass
        else:
            # Find shortest paths from non-Tier-0 principals to either target_id or any Tier-0 asset
            targets = (
                {target_id}
                if target_id and target_id in self.nodes
                else {
                    nid
                    for nid, n in self.nodes.items()
                    if n.tier == Tier.TIER_0
                }
            )
            sources = (
                [source_id]
                if source_id and source_id in self.nodes
                else [
                    nid
                    for nid, n in self.nodes.items()
                    if n.tier in LOWER_TIERS
                    and n.node_type in PRINCIPAL_TYPES
                    and nid not in targets
                ]
            )
            # Run reverse multi-source BFS from targets on reversed graph for speed
            rev_g = g.reverse(copy=False)
            shortest_from_target: dict[str, list[str]] = {}
            queue: deque[tuple[str, list[str]]] = deque()
            for t in targets:
                shortest_from_target[t] = [t]
                queue.append((t, [t]))

            while queue:
                curr, rev_path = queue.popleft()
                if len(rev_path) - 1 >= max_depth:
                    continue
                for nxt in rev_g.neighbors(curr):
                    if nxt not in shortest_from_target:
                        new_rev = rev_path + [nxt]
                        shortest_from_target[nxt] = new_rev
                        queue.append((nxt, new_rev))

            for src in sources:
                if src in shortest_from_target:
                    fwd_path = list(reversed(shortest_from_target[src]))
                    if len(fwd_path) > 1:
                        paths.append(self._path_to_model(g, fwd_path))

            paths.sort(key=lambda p: (p.length, -SEVERITY_ORDER[p.max_severity], p.source_name))
            paths = paths[:limit]

        # Build induced subgraph of all returned paths
        sub_node_ids: set[str] = set()
        sub_edge_ids: set[str] = set()
        for p in paths:
            sub_node_ids.update(p.nodes)
            sub_edge_ids.update(p.edges)

        graph_data = ControlGraphData(
            nodes=[self.nodes[nid] for nid in sub_node_ids],
            edges=[self.edges[eid] for eid in sub_edge_ids if eid in self.edges],
            meta={
                "query_type": "shortest_paths",
                "path_count": len(paths),
                "source_id": source_id,
                "target_id": target_id,
                "to_tier0": to_tier0 or (target_id is None),
            },
        )
        return paths, graph_data

    def _exposed_non_tier0_to_tier0(
        self, excluded_edge_ids: set[str] | None = None
    ) -> set[str]:
        """Return set of non-Tier-0 principal IDs that have at least one control path to any Tier-0 node."""
        g = self._filtered_subgraph_view(excluded_edge_ids=excluded_edge_ids)
        tier0_ids = {nid for nid, n in self.nodes.items() if n.tier == Tier.TIER_0}
        if not tier0_ids:
            return set()

        rev_g = g.reverse(copy=False)
        visited: set[str] = set(tier0_ids)
        queue: deque[str] = deque(tier0_ids)

        while queue:
            curr = queue.popleft()
            for nxt in rev_g.neighbors(curr):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)

        return {
            nid
            for nid in visited
            if nid not in tier0_ids
            and self.nodes[nid].tier in LOWER_TIERS
            and self.nodes[nid].node_type in PRINCIPAL_TYPES
        }

    def find_chokepoints(
        self,
        *,
        limit: int = 12,
        excluded_edge_ids: set[str] | None = None,
    ) -> list[Chokepoint]:
        """Identify the highest-leverage remediable edges whose removal disconnects non-Tier-0 principals from Tier 0."""
        baseline_exposed = self._exposed_non_tier0_to_tier0(excluded_edge_ids=excluded_edge_ids)
        if not baseline_exposed:
            return []

        paths, _ = self.shortest_paths(
            to_tier0=True,
            limit=500,
            excluded_edge_ids=excluded_edge_ids,
        )
        edge_path_counts: Counter[str] = Counter()
        for p in paths:
            for eid in p.edges:
                edge_path_counts[eid] += 1

        # Candidate edges: edges participating in shortest paths, prioritizing non-structural / remediable edges
        candidate_eids = [
            eid
            for eid, _ in edge_path_counts.most_common(40)
            if eid in self.edges
        ]
        # Also include any direct non-Tier-0 -> Tier-0 non-structural edges
        for eid, e in self.modeled.items():
            if excluded_edge_ids and eid in excluded_edge_ids:
                continue
            if (
                self.nodes[e.source].tier in LOWER_TIERS
                and self.nodes[e.target].tier == Tier.TIER_0
                and not e.metadata.is_structural
                and eid not in candidate_eids
            ):
                candidate_eids.append(eid)

        base_excl = set(excluded_edge_ids or set())
        chokepoints: list[Chokepoint] = []
        total_exposed = len(baseline_exposed)

        for eid in candidate_eids:
            e = self.edges[eid]
            # Structural CONTAINS edges on OUs aren't typically "deleted" without moving objects, deprioritize unless needed
            if e.edge_type == EdgeType.CONTAINS:
                continue
            after_exposed = self._exposed_non_tier0_to_tier0(
                excluded_edge_ids=base_excl | {eid}
            )
            disconnected = len(baseline_exposed - after_exposed)
            p_broken = edge_path_counts[eid]
            if disconnected == 0 and p_broken == 0:
                continue
            src = self.nodes[e.source]
            tgt = self.nodes[e.target]
            impact_pct = round((disconnected / total_exposed) * 100.0, 1) if total_exposed else 0.0
            chokepoints.append(
                Chokepoint(
                    edge_id=eid,
                    source_id=src.id,
                    source_name=src.name,
                    source_type=src.node_type,
                    source_tier=src.tier,
                    target_id=tgt.id,
                    target_name=tgt.name,
                    target_type=tgt.node_type,
                    target_tier=tgt.tier,
                    edge_type=e.edge_type,
                    severity=e.metadata.severity,
                    paths_broken=p_broken,
                    principals_disconnected=disconnected,
                    impact_percent=impact_pct,
                    remediation=e.metadata.remediation,
                )
            )

        chokepoints.sort(
            key=lambda c: (
                self.edges[c.edge_id].metadata.is_structural,
                -c.principals_disconnected,
                -c.paths_broken,
                -SEVERITY_ORDER[c.severity],
                c.edge_id,
            )
        )
        return chokepoints[:limit]

    def audit_findings(self, excluded_edge_ids: set[str] | None = None) -> list[AuditFinding]:
        """Run automated ANSSI-aligned Active Directory control-path security checks."""
        excl = excluded_edge_ids or set()
        active_edges = [e for eid, e in self.modeled.items() if eid not in excl]
        findings: list[AuditFinding] = []

        # 1. Non-Tier-0 DCSync privileges
        dcsync_edges = [
            e
            for e in active_edges
            if e.edge_type == EdgeType.DCSYNC and self.nodes[e.source].tier in LOWER_TIERS
        ]
        if dcsync_edges:
            findings.append(
                AuditFinding(
                    id="finding-dcsync",
                    rule_id="ADCP-001",
                    title="Reported replication permissions outside Tier 0",
                    severity=Severity.CRITICAL,
                    category="ACL / Replication",
                    description="Review the supplied classification, object scope and effective permissions with the directory owner.",
                    remediation=EDGE_CATALOG[EdgeType.DCSYNC].remediation,
                    affected_nodes=sorted({e.source for e in dcsync_edges}),
                    affected_edges=[e.id for e in dcsync_edges],
                    count=len(dcsync_edges),
                )
            )

        # 2. ADCS ESC1 misconfigured certificate templates
        esc1_edges = [e for e in active_edges if e.edge_type == EdgeType.ESC1_CONTROL]
        if esc1_edges:
            findings.append(
                AuditFinding(
                    id="finding-adcs-esc1",
                    rule_id="ADCP-002",
                    title="Supplied certificate template classification (ESC1) requires validation",
                    severity=Severity.CRITICAL,
                    category="ADCS",
                    description="The input reports a template concern. Publication, issuance policy and effective enrollment rights remain unverified.",
                    remediation=EDGE_CATALOG[EdgeType.ESC1_CONTROL].remediation,
                    reference=f"Supplied by {self.meta.source_format} snapshot {self.meta.id}",
                    affected_nodes=sorted({e.source for e in esc1_edges} | {e.target for e in esc1_edges}),
                    affected_edges=[e.id for e in esc1_edges],
                    count=len(esc1_edges),
                )
            )

        # 3. Direct ACL takeover edges from Non-Tier-0 to Tier-0
        dangerous_acl_types = {
            EdgeType.GENERIC_ALL,
            EdgeType.WRITE_DACL,
            EdgeType.WRITE_OWNER,
            EdgeType.OWNS,
            EdgeType.ADD_MEMBER,
            EdgeType.WRITE_KEY_CREDENTIAL_LINK,
            EdgeType.ALL_EXTENDED_RIGHTS,
            EdgeType.FORCE_CHANGE_PASSWORD,
        }
        cross_tier_acls = [
            e
            for e in active_edges
            if e.edge_type in dangerous_acl_types
            and self.nodes[e.source].tier in LOWER_TIERS
            and self.nodes[e.target].tier == Tier.TIER_0
        ]
        if cross_tier_acls:
            findings.append(
                AuditFinding(
                    id="finding-cross-tier-acl",
                    rule_id="ADCP-003",
                    title="Potential cross-tier access to Tier 0",
                    severity=Severity.CRITICAL,
                    category="ACL / Tiering",
                    description="Reported ACL or ownership relationships require effective access verification.",
                    remediation="Audit and remove explicit non-Tier-0 ACEs on Tier-0 objects and verify AdminSDHolder consistency.",
                    affected_nodes=sorted({e.source for e in cross_tier_acls} | {e.target for e in cross_tier_acls}),
                    affected_edges=[e.id for e in cross_tier_acls],
                    count=len(cross_tier_acls),
                )
            )

        # 4. GPO Delegation risking Tier-0 or broad OU takeover
        gpo_edit_edges = [
            e
            for e in active_edges
            if e.edge_type in {EdgeType.CAN_EDIT_GPO, EdgeType.GENERIC_ALL, EdgeType.WRITE_DACL, EdgeType.GENERIC_WRITE}
            and self.nodes[e.target].node_type == NodeType.GPO
            and self.nodes[e.source].tier in LOWER_TIERS
        ]
        scoped_gpos = {
            e.source for e in active_edges if e.edge_type == EdgeType.GPLINK
            and self.nodes[e.target].tier in {Tier.TIER_0, Tier.TIER_1}
        }
        risky_gpo_edges = [e for e in gpo_edit_edges if e.target in scoped_gpos]
        if risky_gpo_edges:
            findings.append(
                AuditFinding(
                    id="finding-gpo-delegation",
                    rule_id="ADCP-004",
                    title="Reported GPO editing rights in a supplied privileged policy scope",
                    severity=Severity.HIGH,
                    category="GPO",
                    description="Check the supplied scope against current policy results, inheritance and filters.",
                    remediation=EDGE_CATALOG[EdgeType.CAN_EDIT_GPO].remediation,
                    affected_nodes=sorted({e.source for e in risky_gpo_edges} | {e.target for e in risky_gpo_edges}),
                    affected_edges=[e.id for e in risky_gpo_edges],
                    count=len(risky_gpo_edges),
                )
            )

        # 5. Unconstrained Kerberos Delegation on non-DC hosts
        unconstrained = [
            e for e in active_edges if e.edge_type == EdgeType.UNCONSTRAINED_DELEGATION
        ]
        unconstrained_nodes = [
            n.id
            for n in self.nodes.values()
            if n.node_type == NodeType.COMPUTER
            and n.properties.get("unconstrained_delegation") is True
            and not n.properties.get("is_dc")
        ]
        if unconstrained or unconstrained_nodes:
            findings.append(
                AuditFinding(
                    id="finding-unconstrained-delegation",
                    rule_id="ADCP-005",
                    title="Kerberos Unconstrained Delegation enabled on non-Domain Controller hosts",
                    severity=Severity.HIGH,
                    category="Kerberos Delegation",
                    description="Member servers configured for unconstrained delegation cache TGTs of authenticating users, threatening Tier-0 isolation.",
                    remediation=EDGE_CATALOG[EdgeType.UNCONSTRAINED_DELEGATION].remediation,
                    affected_nodes=sorted(set(unconstrained_nodes) | {e.source for e in unconstrained}),
                    affected_edges=[e.id for e in unconstrained],
                    count=max(len(unconstrained), len(unconstrained_nodes)),
                )
            )

        # 6. Constrained Delegation / RBCD targeting Tier-0 or Tier-1 hosts
        delegation_edges = [
            e
            for e in active_edges
            if e.edge_type in {EdgeType.ALLOWED_TO_DELEGATE, EdgeType.ALLOWED_TO_ACT}
            and self.nodes[e.source].tier in LOWER_TIERS
            and self.nodes[e.source].tier > self.nodes[e.target].tier
        ]
        if delegation_edges:
            findings.append(
                AuditFinding(
                    id="finding-constrained-delegation",
                    rule_id="ADCP-006",
                    title="Kerberos Constrained Delegation or RBCD crosses AD tier boundaries",
                    severity=Severity.HIGH,
                    category="Kerberos Delegation",
                    description="Lower-tier accounts or servers can delegate Kerberos authentication to higher-tier servers.",
                    remediation=EDGE_CATALOG[EdgeType.ALLOWED_TO_DELEGATE].remediation,
                    affected_nodes=sorted({e.source for e in delegation_edges} | {e.target for e in delegation_edges}),
                    affected_edges=[e.id for e in delegation_edges],
                    count=len(delegation_edges),
                )
            )

        # 7. Reported mailbox delegation and administration are distinct assertions.
        mailbox_targets = {e.target for e in active_edges if e.metadata.category == EdgeCategory.EXCHANGE}
        mailboxes = [self.nodes[nid] for nid in mailbox_targets if self.nodes[nid].node_type == NodeType.MAILBOX]
        mailbox_exposed_edges: list[ADEdge] = []
        mailbox_exposed_nodes: set[str] = set()
        for mb in mailboxes:
            # Only Exchange relationships provide evidence at the mailbox itself.
            unrelated = {
                eid for _, _, eid, edge in self.control_graph.in_edges(mb.id, keys=True, data="edge")
                if edge.metadata.category != EdgeCategory.EXCHANGE
                or edge.source == mb.properties.get("owner_id")
            }
            sub = self.who_controls(
                mb.id,
                max_depth=6,
                exclude_tier0_sources=True,
                excluded_edge_ids=excl | unrelated,
            )
            non_owner_controllers = [
                n.id
                for n in sub.nodes
                if n.id != mb.id
                and n.node_type in PRINCIPAL_TYPES
                and n.tier in LOWER_TIERS
                and n.id != mb.properties.get("owner_id")
            ]
            if non_owner_controllers:
                mailbox_exposed_nodes.update(non_owner_controllers)
                mailbox_exposed_edges.extend(sub.edges)
        if mailbox_exposed_nodes:
            kinds = {edge.edge_type for edge in mailbox_exposed_edges if edge.target in mailbox_targets}
            guidance = " ".join(
                EDGE_CATALOG[kind].remediation
                for kind in (EdgeType.FULL_ACCESS_MAILBOX, EdgeType.WRITE_EXCHANGE_PERMISSIONS)
                if kind in kinds
            )
            findings.append(
                AuditFinding(
                    id="finding-executive-mailbox",
                    rule_id="ADCP-007",
                    title="Modeled paths to mailboxes with reported Exchange permissions",
                    severity=Severity.HIGH,
                    category="Exchange / Data Access",
                    description=f"{len(mailbox_exposed_nodes)} non-Tier-0 principals have modeled paths to mailbox objects. Confirm actual mailbox permissions separately.",
                    remediation=guidance,
                    reference="ANSSI AD Control Paths (Exchange & Sensitive Data Isolation)",
                    affected_nodes=sorted(mailbox_exposed_nodes),
                    affected_edges=sorted({e.id for e in mailbox_exposed_edges}),
                    count=len(mailbox_exposed_nodes),
                )
            )

        # 8. Cross-tier Local Administrator rights
        cross_tier_admin = [
            e
            for e in active_edges
            if e.edge_type == EdgeType.ADMIN_TO
            and self.nodes[e.source].tier in LOWER_TIERS
            and self.nodes[e.source].tier > self.nodes[e.target].tier
        ]
        if cross_tier_admin:
            findings.append(
                AuditFinding(
                    id="finding-cross-tier-admin",
                    rule_id="ADCP-008",
                    title="Lower-tier principals hold local Administrator rights on higher-tier hosts",
                    severity=Severity.MEDIUM,
                    category="Tiering / Local Admin",
                    description="Tier-2 or Tier-1 accounts have local Administrator membership on higher-tier servers, violating the Active Directory tiering model.",
                    remediation=EDGE_CATALOG[EdgeType.ADMIN_TO].remediation,
                    affected_nodes=sorted({e.source for e in cross_tier_admin} | {e.target for e in cross_tier_admin}),
                    affected_edges=[e.id for e in cross_tier_admin],
                    count=len(cross_tier_admin),
                )
            )

        enabled_users = [n for n in self.nodes.values() if n.node_type == NodeType.USER and n.enabled]
        flagged = [n.id for n in enabled_users if n.properties.get("dont_req_preauth") is True]
        if flagged:
            findings.append(AuditFinding(
                id="finding-account-hygiene", rule_id="ADCP-009",
                title="Accounts reported with Kerberos pre-authentication disabled",
                severity=Severity.MEDIUM, category="Account Hygiene",
                description="The supplied account configuration explicitly reports this setting.",
                remediation="Review each exception against the approved authentication policy.",
                affected_nodes=flagged, count=len(flagged),
            ))
        services = [n.id for n in enabled_users if n.properties.get("has_spn") is True
                    and n.tier in {Tier.TIER_0, Tier.TIER_1}]
        if services:
            findings.append(AuditFinding(
                id="review-service-accounts", rule_id="ADCP-I01",
                title="Review privileged service identities", severity=Severity.INFO,
                category="Inventory", description="An SPN identifies a service. Its presence alone is not a policy violation.",
                remediation="Confirm ownership, expected use and account management policy.",
                affected_nodes=services, count=len(services),
            ))

        findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id))
        return findings

    def compute_health_score(self, excluded_edge_ids: set[str] | None = None) -> tuple[int | None, str | None, list[AuditFinding]]:
        """Compute a 0-100 AD Control Path Health Score (higher = safer)."""
        findings = self.audit_findings(excluded_edge_ids=excluded_edge_ids)
        if self.coverage.status == "insufficient" or (excluded_edge_ids and self.modeled.keys() <= excluded_edge_ids):
            return None, None, findings
        exposed = self._exposed_non_tier0_to_tier0(excluded_edge_ids=excluded_edge_ids)
        total_non_t0 = sum(
            1
            for n in self.nodes.values()
            if n.tier in LOWER_TIERS and n.node_type in PRINCIPAL_TYPES
        )

        score = 100
        # Penalize by finding severity
        for f in findings:
            if f.severity == Severity.CRITICAL:
                score -= 11
            elif f.severity == Severity.HIGH:
                score -= 6
            elif f.severity == Severity.MEDIUM:
                score -= 3
            elif f.severity == Severity.LOW:
                score -= 1

        # Penalize by Tier-0 exposure ratio (up to 25 pts)
        if total_non_t0 > 0:
            ratio = len(exposed) / total_non_t0
            score -= int(round(ratio * 25))

        score = max(0, min(100, score))
        if score >= 90:
            grade = "A"
        elif score >= 75:
            grade = "B"
        elif score >= 55:
            grade = "C"
        elif score >= 35:
            grade = "D"
        else:
            grade = "F"
        return score, grade, findings

    def summary(self) -> GraphSummary:
        score, grade, findings = self.compute_health_score()
        exposed = self._exposed_non_tier0_to_tier0()
        total_non_t0 = sum(
            1
            for n in self.nodes.values()
            if n.tier in LOWER_TIERS and n.node_type in PRINCIPAL_TYPES
        )
        tier0_count = sum(1 for n in self.nodes.values() if n.tier == Tier.TIER_0)

        nodes_by_type = Counter(n.node_type.value for n in self.nodes.values())
        nodes_by_tier = Counter(f"Tier {n.tier.value}" if n.tier != Tier.UNKNOWN else "Unknown" for n in self.nodes.values())
        edges_by_cat = Counter(e.metadata.category.value for e in self.edges.values())
        sev_counts = Counter(f.severity for f in findings)

        exposure_pct = round((len(exposed) / total_non_t0) * 100.0, 1) if total_non_t0 else 0.0

        return GraphSummary(
            snapshot=self.meta,
            coverage=self.coverage,
            health_score=score,
            grade=grade,
            total_nodes=len(self.nodes),
            total_edges=len(self.edges),
            nodes_by_type=dict(nodes_by_type),
            nodes_by_tier=dict(nodes_by_tier),
            edges_by_category=dict(edges_by_cat),
            tier0_count=tier0_count,
            non_tier0_controlling_tier0=len(exposed),
            total_non_tier0_principals=total_non_t0,
            exposure_percent=exposure_pct,
            critical_findings=sev_counts[Severity.CRITICAL],
            high_findings=sev_counts[Severity.HIGH],
            medium_findings=sev_counts[Severity.MEDIUM],
            low_findings=sev_counts[Severity.LOW],
        )

    def simulate_what_if(self, edge_ids_to_remove: list[str]) -> WhatIfResult:
        """Simulate removing one or more edges and measure reduction in Tier-0 exposure."""
        valid_ids = [eid for eid in edge_ids_to_remove if eid in self.edges]
        before_exposed = self._exposed_non_tier0_to_tier0()
        after_exposed = self._exposed_non_tier0_to_tier0(excluded_edge_ids=set(valid_ids))

        before_score, _, _ = self.compute_health_score()
        after_score, _, _ = self.compute_health_score(excluded_edge_ids=set(valid_ids))

        remediated = len(before_exposed - after_exposed)
        reduction_pct = (
            round((remediated / len(before_exposed)) * 100.0, 1)
            if before_exposed
            else 0.0
        )
        remaining_paths, _ = self.shortest_paths(
            to_tier0=True,
            limit=10,
            excluded_edge_ids=set(valid_ids),
        )
        return WhatIfResult(
            removed_edge_ids=valid_ids,
            before_exposed_principals=len(before_exposed),
            after_exposed_principals=len(after_exposed),
            principals_remediated=remediated,
            reduction_percent=reduction_pct,
            before_health_score=before_score,
            after_health_score=after_score,
            remaining_paths_sample=remaining_paths,
        )

    def export_graphml(self) -> str:
        """Export graph to GraphML (compatible with Gephi, yEd, Cytoscape Desktop)."""
        export_g = nx.MultiDiGraph()
        for nid, n in self.nodes.items():
            export_g.add_node(
                nid,
                name=n.name,
                node_type=n.node_type.value,
                domain=n.domain,
                tier=int(n.tier.value),
                high_value=bool(n.high_value),
                enabled=bool(n.enabled),
                distinguished_name=n.distinguished_name,
            )
        for eid, e in self.edges.items():
            export_g.add_edge(
                e.source,
                e.target,
                key=eid,
                edge_type=e.edge_type.value,
                category=e.metadata.category.value,
                severity=e.metadata.severity.value,
                is_inherited=bool(e.is_inherited),
            )
        buf = BytesIO()
        nx.write_graphml(export_g, buf)
        return buf.getvalue().decode("utf-8")

    def export_markdown_report(self) -> str:
        """Generate a clean executive & technical Markdown AD Control Paths audit report."""
        s = self.summary()
        findings = self.audit_findings()
        chokepoints = self.find_chokepoints(limit=8)

        lines = [
            f"# Active Directory Control Paths Audit Report: {s.snapshot.domain}",
            "",
            f"- **Snapshot:** `{s.snapshot.name}` (`{s.snapshot.id}`)",
            f"- **Generated:** `{s.snapshot.created_at}`",
            f"- **Evidence** {', '.join(s.coverage.evidence) or 'none'}",
            f"- **Unresolved references** {s.coverage.unresolved_references}",
            f"- **Rules without evidence** {', '.join(s.coverage.skipped_rules) or 'none'}",
            *[f"- {line}" for line in s.coverage.limitations],
            f"- **Model score** {s.health_score}/100 ({s.grade})" if s.health_score is not None else "- **Insufficient data**",
            f"- **Graph Size:** {s.total_nodes} nodes, {s.total_edges} control relations",
            f"- **Tier-0 Exposure:** **{s.non_tier0_controlling_tier0} / {s.total_non_tier0_principals}** non-Tier-0 principals ({s.exposure_percent}%) have a control path to Tier 0",
            "",
            "## Top Remediation Chokepoints",
            "",
            "| Edge | Relation | Severity | Principals Disconnected | Impact |",
            "|---|---|---|---:|---:|",
        ]
        for cp in chokepoints:
            lines.append(
                f"| `{cp.source_name}` -> `{cp.target_name}` | `{cp.edge_type.value}` | {cp.severity.value.upper()} | {cp.principals_disconnected} | {cp.impact_percent}% |"
            )

        lines.extend(["", "## Security Findings", ""])
        for f in findings:
            lines.extend(
                [
                    f"### [{f.severity.value.upper()}] {f.rule_id}: {f.title}",
                    f"- **Category:** {f.category} | **Instances:** {f.count}",
                    f"- **Description:** {f.description}",
                    f"- **Remediation:** {f.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)


def compare_snapshots(base: ControlGraphEngine, target: ControlGraphEngine) -> dict[str, Any]:
    """Compute a structured before/after diff between two AD Control Paths snapshots."""
    base_summary = base.summary()
    target_summary = target.summary()

    def identity(n: ADNode) -> tuple[str, str]:
        guid = n.properties.get("objectGUID") or n.properties.get("objectguid")
        if isinstance(guid, str) and guid.strip():
            return ("guid", guid.strip().casefold())
        return (n.domain.casefold(), n.sid or n.id)

    base_nodes_by_sig = {identity(n): n for n in base.nodes.values()}
    target_nodes_by_sig = {identity(n): n for n in target.nodes.values()}

    added_nodes = [
        n.model_dump()
        for sig, n in target_nodes_by_sig.items()
        if sig not in base_nodes_by_sig
    ]
    removed_nodes = [
        n.model_dump()
        for sig, n in base_nodes_by_sig.items()
        if sig not in target_nodes_by_sig
    ]
    added_nodes.sort(key=lambda x: (x["tier"], x["name"].lower()))
    removed_nodes.sort(key=lambda x: (x["tier"], x["name"].lower()))

    def edge_groups(eng: ControlGraphEngine) -> dict[tuple, dict[str, dict[str, Any]]]:
        groups = defaultdict(dict)
        for e in eng.edges.values():
            src, tgt = eng.nodes[e.source], eng.nodes[e.target]
            sig = (identity(src), identity(tgt), e.edge_type, e.is_inherited,
                   json.dumps(e.properties, sort_keys=True))
            groups[sig][e.id] = {
                "id": e.id,
                "source_id": src.id,
                "source_name": src.name,
                "source_type": src.node_type.value,
                "source_tier": int(src.tier.value),
                "target_id": tgt.id,
                "target_name": tgt.name,
                "target_type": tgt.node_type.value,
                "target_tier": int(tgt.tier.value),
                "edge_type": e.edge_type.value,
                "severity": e.metadata.severity.value,
                "category": e.metadata.category.value,
                "is_inherited": bool(e.is_inherited),
                "is_structural": bool(e.metadata.is_structural),
            }
        return groups

    base_edges = edge_groups(base)
    target_edges = edge_groups(target)

    def difference(left, right) -> list[dict[str, Any]]:
        # Pair identical IDs first, then equivalent records with regenerated IDs.
        result = []
        for sig, group in left.items():
            other = right.get(sig, {})
            excess = len(group) - len(other)
            if excess > 0:
                result.extend([item for eid, item in group.items() if eid not in other][:excess])
        return result

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    added_edges = difference(target_edges, base_edges)
    removed_edges = difference(base_edges, target_edges)
    added_edges.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["source_name"].lower()))
    removed_edges.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["source_name"].lower()))

    base_findings = {f.rule_id: f for f in base.audit_findings()}
    target_findings = {f.rule_id: f for f in target.audit_findings()}

    resolved_findings: list[dict[str, Any]] = []
    new_findings: list[dict[str, Any]] = []
    for rid, bf in base_findings.items():
        tf = target_findings.get(rid)
        if tf is None:
            resolved_findings.append(
                {
                    "rule_id": rid,
                    "title": bf.title,
                    "severity": bf.severity.value,
                    "before_count": bf.count,
                    "after_count": 0,
                }
            )
        elif tf.count < bf.count:
            resolved_findings.append(
                {
                    "rule_id": rid,
                    "title": bf.title,
                    "severity": bf.severity.value,
                    "before_count": bf.count,
                    "after_count": tf.count,
                }
            )
    for rid, tf in target_findings.items():
        bf = base_findings.get(rid)
        if bf is None:
            new_findings.append(
                {
                    "rule_id": rid,
                    "title": tf.title,
                    "severity": tf.severity.value,
                    "before_count": 0,
                    "after_count": tf.count,
                }
            )
        elif tf.count > bf.count:
            new_findings.append(
                {
                    "rule_id": rid,
                    "title": tf.title,
                    "severity": tf.severity.value,
                    "before_count": bf.count,
                    "after_count": tf.count,
                }
            )

    return {
        "base": base_summary.model_dump(),
        "target": target_summary.model_dump(),
        "deltas": {
            "health_score": (
                target_summary.health_score - base_summary.health_score
                if target_summary.health_score is not None and base_summary.health_score is not None else None
            ),
            "exposure_percent": round(
                target_summary.exposure_percent - base_summary.exposure_percent, 1
            ),
            "exposed_principals": (
                target_summary.non_tier0_controlling_tier0
                - base_summary.non_tier0_controlling_tier0
            ),
            "total_nodes": target_summary.total_nodes - base_summary.total_nodes,
            "total_edges": target_summary.total_edges - base_summary.total_edges,
            "critical_findings": (
                target_summary.critical_findings - base_summary.critical_findings
            ),
            "high_findings": target_summary.high_findings - base_summary.high_findings,
        },
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "resolved_findings": resolved_findings,
        "new_findings": new_findings,
    }
