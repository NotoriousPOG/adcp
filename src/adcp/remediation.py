"""Review artifacts describe simulated changes without executing directory writes."""

from __future__ import annotations

import json
from typing import Any

from adcp.graph import ControlGraphEngine
from adcp.models import EdgeType
from adcp.snapshot_csv import write_snapshot_csv


def _review_rows(engine: ControlGraphEngine, edge_ids: list[str]) -> list[dict[str, Any]]:
    rows = []
    for eid in dict.fromkeys(edge_ids):
        edge = engine.edges[eid]
        src, tgt = engine.nodes[edge.source], engine.nodes[edge.target]
        scope = {
            EdgeType.ALLOWED_TO_ACT: "Verify the complete delegate list and retain all other principals.",
            EdgeType.WRITE_EXCHANGE_PERMISSIONS: "Review Exchange administration rights separately from mailbox access.",
            EdgeType.FULL_ACCESS_MAILBOX: "Confirm the mailbox and the exact Full Access grant.",
        }.get(edge.edge_type, "Verify the exact assignment and retain unrelated grants.")
        if edge.is_inherited:
            scope += " Identify the source of inheritance before approval."
        rows.append({
            "snapshot": engine.meta.id, "edge": eid, "relation": edge.edge_type.value,
            "source": src.name, "source_id": src.id, "target": tgt.name, "target_id": tgt.id,
            "inherited": edge.is_inherited, "review": scope,
        })
    return rows


def generate_powershell_script(engine: ControlGraphEngine, edge_ids: list[str]) -> str:
    """Compatibility export. Only a constant guard and review text can execute."""
    lines = [
        "param([switch]$Apply)",
        "if ($Apply) { throw 'Review only. Live changes are disabled.' }",
        "Write-Output 'DRY-RUN. Review the proposed records below. No changes were made.'",
    ]
    for row in _review_rows(engine, edge_ids):
        # JSON escapes line breaks and Unicode quote variants before PS quoting.
        text = json.dumps(row, ensure_ascii=True).replace("'", "''")
        lines.append(f"Write-Output '{text}'")
    return "\n".join(lines)


def generate_change_runbook_markdown(engine: ControlGraphEngine, edge_ids: list[str]) -> str:
    rows = _review_rows(engine, edge_ids)
    sim = engine.simulate_what_if(edge_ids)
    return "\n".join([
        "# Active Directory Remediation Plan", "",
        "**Manual review only.** This simulation changes a local copy of the graph.",
        "Effective permissions and policy applicability require separate verification.", "",
        f"Modeled Tier 0 exposure changes from {sim.before_exposed_principals} "
        f"to {sim.after_exposed_principals} principals.", "",
        "## Proposed records", "",
        *("    " + json.dumps(row, ensure_ascii=True) for row in rows), "",
        "## Approval and rollback", "",
        "Confirm object identities, assignment scope and inheritance against the authoritative service.",
        "Capture the full original state and obtain approval. Stop if the affected records are ambiguous.",
        "Rollback requires the administrator's verified backup. A graph export cannot restore directory state.",
        "Validate the result and compare unrelated assignments before closing the change.", "",
    ])


def export_hardened_csv(engine: ControlGraphEngine, excluded_edge_ids: set[str]) -> str:
    return write_snapshot_csv(
        engine.meta.domain, engine.nodes,
        (edge for eid, edge in engine.edges.items() if eid not in excluded_edge_ids),
    )


def export_hardened_json_dict(engine: ControlGraphEngine, excluded_edge_ids: set[str]) -> dict[str, Any]:
    """Export the edited/hardened graph as ADCP v2 JSON with removed edges filtered out."""
    kept_edges = [e.model_dump() for eid, e in engine.edges.items() if eid not in excluded_edge_ids]
    return {
        "domain": engine.meta.domain,
        "snapshot": {**engine.meta.model_dump(), "edge_count": len(kept_edges)},
        "simulation_only": True,
        "remediations_applied": sorted(excluded_edge_ids),
        "nodes": [n.model_dump() for n in engine.nodes.values()],
        "edges": kept_edges,
    }
