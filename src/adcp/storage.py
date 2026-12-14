"""Embedded SQLite persistence layer for AD Control Paths snapshots."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from adcp.models import ADEdge, ADNode, EdgeType, NodeType, SnapshotMeta, Tier

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    source_format TEXT NOT NULL,
    created_at TEXT NOT NULL,
    node_count INTEGER NOT NULL DEFAULT 0,
    edge_count INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS nodes (
    snapshot_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    node_type TEXT NOT NULL,
    domain TEXT NOT NULL,
    distinguished_name TEXT NOT NULL DEFAULT '',
    sid TEXT,
    tier INTEGER NOT NULL DEFAULT 2,
    high_value INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    ou TEXT,
    description TEXT NOT NULL DEFAULT '',
    properties_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (snapshot_id, id),
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_nodes_snapshot_type ON nodes(snapshot_id, node_type);
CREATE INDEX IF NOT EXISTS idx_nodes_snapshot_tier ON nodes(snapshot_id, tier);
CREATE INDEX IF NOT EXISTS idx_nodes_snapshot_name ON nodes(snapshot_id, name);

CREATE TABLE IF NOT EXISTS edges (
    snapshot_id TEXT NOT NULL,
    id TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    is_inherited INTEGER NOT NULL DEFAULT 0,
    properties_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (snapshot_id, id),
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_edges_snapshot_source ON edges(snapshot_id, source);
CREATE INDEX IF NOT EXISTS idx_edges_snapshot_target ON edges(snapshot_id, target);
CREATE INDEX IF NOT EXISTS idx_edges_snapshot_type ON edges(snapshot_id, edge_type);

CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class GraphConflict(ValueError):
    """A graph edit conflicts with the current snapshot."""


class SQLiteStore:
    """Zero-dependency embedded SQLite store for AD control graphs."""

    def __init__(self, db_path: str | Path = "adcp.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.db_path.exists():
            self.db_path.touch(mode=0o600, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def save_snapshot(
        self,
        *,
        name: str,
        domain: str,
        source_format: str,
        nodes: list[ADNode],
        edges: list[ADEdge],
        description: str = "",
        snapshot_id: str | None = None,
    ) -> SnapshotMeta:
        sid = snapshot_id or f"snap-{uuid.uuid4().hex[:10]}"
        created_at = datetime.now(timezone.utc).isoformat()

        # Never silently drop records during persistence.
        node_map: dict[str, ADNode] = {n.id: n for n in nodes}
        if len(node_map) != len(nodes):
            raise GraphConflict("Duplicate node identifier in snapshot")
        valid_edges: dict[str, ADEdge] = {}
        for edge in edges:
            if edge.source not in node_map or edge.target not in node_map:
                raise GraphConflict("Unresolved relation endpoint. Include all referenced nodes.")
            if edge.id in valid_edges:
                raise GraphConflict("Duplicate edge identifier in snapshot")
            valid_edges[edge.id] = edge

        meta = SnapshotMeta(
            id=sid,
            name=name,
            domain=domain,
            source_format=source_format,
            created_at=created_at,
            node_count=len(node_map),
            edge_count=len(valid_edges),
            description=description,
        )

        with self._connect() as conn:
            conn.execute("DELETE FROM snapshots WHERE id = ?", (sid,))
            conn.execute(
                """
                INSERT INTO snapshots (id, name, domain, source_format, created_at, node_count, edge_count, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    meta.id,
                    meta.name,
                    meta.domain,
                    meta.source_format,
                    meta.created_at,
                    meta.node_count,
                    meta.edge_count,
                    meta.description,
                ),
            )
            conn.executemany(
                """
                INSERT INTO nodes (
                    snapshot_id, id, name, node_type, domain, distinguished_name,
                    sid, tier, high_value, enabled, ou, description, properties_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        sid,
                        n.id,
                        n.name,
                        n.node_type.value,
                        n.domain,
                        n.distinguished_name,
                        n.sid,
                        int(n.tier.value),
                        1 if n.high_value else 0,
                        1 if n.enabled else 0,
                        n.ou,
                        n.description,
                        json.dumps(n.properties),
                    )
                    for n in node_map.values()
                ],
            )
            conn.executemany(
                """
                INSERT INTO edges (
                    snapshot_id, id, source, target, edge_type, is_inherited, properties_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        sid,
                        e.id,
                        e.source,
                        e.target,
                        e.edge_type.value,
                        1 if e.is_inherited else 0,
                        json.dumps(e.properties),
                    )
                    for e in valid_edges.values()
                ],
            )
        return meta

    def list_snapshots(self) -> list[SnapshotMeta]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM snapshots ORDER BY created_at DESC"
            ).fetchall()
        return [SnapshotMeta(**dict(r)) for r in rows]

    def get_snapshot(self, snapshot_id: str) -> SnapshotMeta | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)
            ).fetchone()
        return SnapshotMeta(**dict(row)) if row else None

    def get_latest_snapshot(self) -> SnapshotMeta | None:
        snapshots = self.list_snapshots()
        return snapshots[0] if snapshots else None

    def delete_snapshot(self, snapshot_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM snapshots WHERE id = ?", (snapshot_id,))
            return cur.rowcount > 0

    def get_meta(self, key: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO app_meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def clear_all_snapshots(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM snapshots")
            return cur.rowcount

    def _refresh_counts(self, conn: sqlite3.Connection, snapshot_id: str) -> None:
        node_count = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE snapshot_id = ?", (snapshot_id,)
        ).fetchone()[0]
        edge_count = conn.execute(
            "SELECT COUNT(*) FROM edges WHERE snapshot_id = ?", (snapshot_id,)
        ).fetchone()[0]
        conn.execute(
            "UPDATE snapshots SET node_count = ?, edge_count = ? WHERE id = ?",
            (node_count, edge_count, snapshot_id),
        )

    def upsert_node(self, snapshot_id: str, node: ADNode, *, create_only: bool = False) -> ADNode:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._write_node(conn, snapshot_id, node, create_only)
            self._refresh_counts(conn, snapshot_id)
        return node

    @staticmethod
    def _write_node(conn: sqlite3.Connection, snapshot_id: str, node: ADNode, create_only: bool) -> None:
        exists = conn.execute(
            "SELECT 1 FROM snapshots WHERE id = ?", (snapshot_id,)
        ).fetchone()
        if not exists:
            raise KeyError(f"Snapshot not found: {snapshot_id}")
        if create_only and conn.execute(
            "SELECT 1 FROM nodes WHERE snapshot_id = ? AND id = ?", (snapshot_id, node.id)
        ).fetchone():
            raise GraphConflict(f"Node ID already exists: {node.id}")
        conn.execute(
            """
            INSERT INTO nodes (
                snapshot_id, id, name, node_type, domain, distinguished_name,
                sid, tier, high_value, enabled, ou, description, properties_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(snapshot_id, id) DO UPDATE SET
                name = excluded.name,
                node_type = excluded.node_type,
                domain = excluded.domain,
                distinguished_name = excluded.distinguished_name,
                sid = excluded.sid,
                tier = excluded.tier,
                high_value = excluded.high_value,
                enabled = excluded.enabled,
                ou = excluded.ou,
                description = excluded.description,
                properties_json = excluded.properties_json
            """,
            (
                snapshot_id,
                node.id,
                node.name,
                node.node_type.value,
                node.domain,
                node.distinguished_name,
                node.sid,
                int(node.tier.value),
                1 if node.high_value else 0,
                1 if node.enabled else 0,
                node.ou,
                node.description,
                json.dumps(node.properties),
            ),
        )

    def delete_node(self, snapshot_id: str, node_id: str) -> tuple[ADNode, list[ADEdge]] | None:
        # Capture the undo payload under the same write lock as the deletion.
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM nodes WHERE snapshot_id = ? AND id = ?", (snapshot_id, node_id)
            ).fetchone()
            if row is None:
                return None
            where = "WHERE snapshot_id = ? AND (source = ? OR target = ?)"
            args = (snapshot_id, node_id, node_id)
            edges = [self._edge(r) for r in conn.execute("SELECT * FROM edges " + where, args)]
            conn.execute("DELETE FROM edges " + where, args)
            conn.execute("DELETE FROM nodes WHERE snapshot_id = ? AND id = ?", (snapshot_id, node_id))
            self._refresh_counts(conn, snapshot_id)
            return self._node(row), edges

    def restore_node(self, snapshot_id: str, node: ADNode, edges: list[ADEdge]) -> None:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._write_node(conn, snapshot_id, node, True)
            for edge in edges:
                if node.id not in (edge.source, edge.target):
                    raise GraphConflict("Cannot restore an unrelated edge")
                self._write_edge(conn, snapshot_id, edge, True)
            self._refresh_counts(conn, snapshot_id)

    def upsert_edge(self, snapshot_id: str, edge: ADEdge, *, create_only: bool = False) -> ADEdge:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._write_edge(conn, snapshot_id, edge, create_only)
            self._refresh_counts(conn, snapshot_id)
        return edge

    @staticmethod
    def _write_edge(conn: sqlite3.Connection, snapshot_id: str, edge: ADEdge, create_only: bool) -> None:
        src_ok = conn.execute(
            "SELECT 1 FROM nodes WHERE snapshot_id = ? AND id = ?",
            (snapshot_id, edge.source),
        ).fetchone()
        tgt_ok = conn.execute(
            "SELECT 1 FROM nodes WHERE snapshot_id = ? AND id = ?",
            (snapshot_id, edge.target),
        ).fetchone()
        if not src_ok or not tgt_ok:
            raise KeyError("Source or target node does not exist in snapshot")
        if create_only and conn.execute(
            "SELECT 1 FROM edges WHERE snapshot_id = ? AND id = ?", (snapshot_id, edge.id)
        ).fetchone():
            raise GraphConflict(f"Edge ID already exists: {edge.id}")
        conn.execute(
            """
            INSERT INTO edges (
                snapshot_id, id, source, target, edge_type, is_inherited, properties_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(snapshot_id, id) DO UPDATE SET
                source = excluded.source,
                target = excluded.target,
                edge_type = excluded.edge_type,
                is_inherited = excluded.is_inherited,
                properties_json = excluded.properties_json
            """,
            (
                snapshot_id,
                edge.id,
                edge.source,
                edge.target,
                edge.edge_type.value,
                1 if edge.is_inherited else 0,
                json.dumps(edge.properties),
            ),
        )

    def delete_edge(self, snapshot_id: str, edge_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM edges WHERE snapshot_id = ? AND id = ?",
                (snapshot_id, edge_id),
            )
            if cur.rowcount > 0:
                self._refresh_counts(conn, snapshot_id)
                return True
            return False

    def load_graph(self, snapshot_id: str) -> tuple[SnapshotMeta, list[ADNode], list[ADEdge]]:
        with self._connect() as conn:
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)).fetchone()
            if row is None:
                raise KeyError(f"Snapshot not found: {snapshot_id}")
            meta = SnapshotMeta(**dict(row))
            node_rows = conn.execute(
                "SELECT * FROM nodes WHERE snapshot_id = ?", (snapshot_id,)
            ).fetchall()
            edge_rows = conn.execute(
                "SELECT * FROM edges WHERE snapshot_id = ?", (snapshot_id,)
            ).fetchall()

        return meta, [self._node(r) for r in node_rows], [self._edge(r) for r in edge_rows]

    @staticmethod
    def _node(row: sqlite3.Row) -> ADNode:
        fields = dict(row)
        fields.pop("snapshot_id")
        return ADNode(properties=json.loads(fields.pop("properties_json")), **fields)

    @staticmethod
    def _edge(row: sqlite3.Row) -> ADEdge:
        fields = dict(row)
        fields.pop("snapshot_id")
        return ADEdge(properties=json.loads(fields.pop("properties_json")), **fields)
