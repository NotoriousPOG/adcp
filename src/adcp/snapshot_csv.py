"""Readable CSV with identity-preserving records for snapshot interchange."""

import csv
import io
import json
from collections.abc import Iterable

from adcp.models import ADEdge, ADNode

HEADER = ["source", "target", "relation", "source_type", "target_type", "domain",
          "inherited", "record_type", "adcp_record"]


def is_snapshot_csv(content: bytes) -> bool:
    return content.removeprefix(b"\xef\xbb\xbf").startswith(",".join(HEADER).encode())


def _display(value: str) -> str:
    # Keep spreadsheet formula indicators out of display cells. The typed JSON
    # record preserves the original value without relying on display names.
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def write_snapshot_csv(domain: str, nodes: dict[str, ADNode], edges: Iterable[ADEdge]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(HEADER)
    for edge in edges:
        src, tgt = nodes[edge.source], nodes[edge.target]
        writer.writerow([
            _display(src.name), _display(tgt.name), edge.edge_type.value,
            src.node_type.value, tgt.node_type.value, _display(domain),
            str(edge.is_inherited).lower(), "edge", edge.model_dump_json(),
        ])
    for node in nodes.values():
        writer.writerow([_display(node.name), "", "", node.node_type.value, "", _display(domain),
                         "", "node", node.model_dump_json()])
    writer.writerow(["", "", "", "", "", _display(domain), "", "snapshot", json.dumps({"domain": domain})])
    return buf.getvalue()


def read_snapshot_csv(text: str) -> tuple[str, list[ADNode], list[ADEdge]]:
    rows = csv.DictReader(io.StringIO(text))
    nodes: dict[str, ADNode] = {}
    edges: dict[str, ADEdge] = {}
    domain = None
    for row in rows:
        kind, data = row["record_type"], row["adcp_record"]
        if kind == "node":
            node = ADNode.model_validate_json(data)
            if node.id in nodes:
                raise ValueError(f"CSV row {rows.line_num}: duplicate node")
            nodes[node.id] = node
        elif kind == "edge":
            edge = ADEdge.model_validate_json(data)
            if edge.id in edges or row["relation"] != edge.edge_type.value:
                raise ValueError(f"CSV row {rows.line_num}: duplicate or inconsistent relation")
            edges[edge.id] = edge
        elif kind == "snapshot" and domain is None:
            domain = json.loads(data)["domain"]
        else:
            raise ValueError(f"CSV row {rows.line_num}: invalid record type")
    if not isinstance(domain, str) or not domain:
        raise ValueError("Missing snapshot domain")
    return domain, list(nodes.values()), list(edges.values())
