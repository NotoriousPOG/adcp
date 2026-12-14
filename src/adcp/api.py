"""FastAPI backend for AD Control Paths v2."""

from __future__ import annotations

import os
import re
import sqlite3
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from adcp.access import install_access
from adcp.audit import target as audit_target
from adcp.graph import AmbiguousNode, ControlGraphEngine, compare_snapshots
from adcp.importers.parsers import CSV_TEMPLATE_CONTENT, import_bundle
from adcp.models import (
    EDGE_CATALOG,
    ADEdge,
    ADNode,
    EdgeCategory,
    EdgeType,
    NodeType,
    Tier,
)
from adcp.remediation import (
    export_hardened_csv,
    export_hardened_json_dict,
    generate_change_runbook_markdown,
    generate_powershell_script,
)
from adcp.sample_data import build_sample_dataset
from adcp.storage import GraphConflict, SQLiteStore


class WhoControlsRequest(BaseModel):
    target_id: str
    max_depth: int = Field(default=6, ge=1, le=12)
    exclude_tier0_sources: bool = True
    excluded_edge_ids: list[str] = Field(default_factory=list)
    categories: list[EdgeCategory] | None = None
    snapshot_id: str | None = None


class BlastRadiusRequest(BaseModel):
    source_id: str
    max_depth: int = Field(default=5, ge=1, le=12)
    excluded_edge_ids: list[str] = Field(default_factory=list)
    categories: list[EdgeCategory] | None = None
    snapshot_id: str | None = None


class ShortestPathsRequest(BaseModel):
    source_id: str | None = None
    target_id: str | None = None
    to_tier0: bool = True
    max_depth: int = Field(default=8, ge=1, le=15)
    limit: int = Field(default=50, ge=1, le=200)
    excluded_edge_ids: list[str] = Field(default_factory=list)
    categories: list[EdgeCategory] | None = None
    snapshot_id: str | None = None


class WhatIfRequest(BaseModel):
    edge_ids_to_remove: list[str] = Field(default_factory=list)
    snapshot_id: str | None = None


class ApplyRemediationRequest(WhatIfRequest):
    new_snapshot_name: str = ""


class CreateSnapshotRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    domain: str = Field(default="CORP.LOCAL", min_length=1, max_length=120)
    description: str = ""


class NodeUpsertRequest(BaseModel):
    id: str | None = None
    name: str = Field(..., min_length=1, max_length=200)
    node_type: NodeType
    domain: str | None = None
    distinguished_name: str = ""
    sid: str | None = None
    tier: Tier = Tier.TIER_2
    high_value: bool = False
    enabled: bool = True
    ou: str | None = None
    description: str = ""
    properties: dict[str, Any] = Field(default_factory=dict)
    snapshot_id: str | None = None


class EdgeUpsertRequest(BaseModel):
    id: str | None = None
    source: str
    target: str
    edge_type: EdgeType
    is_inherited: bool = False
    properties: dict[str, Any] = Field(default_factory=dict)
    snapshot_id: str | None = None


class RestoreNodeRequest(BaseModel):
    snapshot_id: str
    node: ADNode
    edges: list[ADEdge]


def create_app(db_path: str | Path | None = None, auto_seed: bool = False) -> FastAPI:
    resolved_db = Path(db_path or os.environ.get("ADCP_DB_PATH", "adcp.db"))
    engine_cache: OrderedDict[str, ControlGraphEngine] = OrderedDict()
    cache_lock = Lock()
    monitor: sqlite3.Connection | None = None
    cached_version: int | None = None

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # data_version must be compared on the same connection. All writes
        # use separate connections, including writes from other processes.
        nonlocal monitor
        monitor = sqlite3.connect(resolved_db, check_same_thread=False)
        try:
            yield
        finally:
            with cache_lock:
                monitor.close()
                monitor = None
                engine_cache.clear()

    app = FastAPI(
        lifespan=lifespan,
        title="AD Control Paths v2 API",
        version="2.0.0",
        description="Active Directory Control Paths auditing, graph analysis, and remediation platform.",
    )
    install_access(app, resolved_db)

    store = SQLiteStore(resolved_db)

    if auto_seed and not store.list_snapshots() and store.get_meta("sample_dismissed") != "1":
        domain, nodes, edges = build_sample_dataset()
        store.save_snapshot(
            name="CORP.LOCAL Enterprise Sample",
            domain=domain,
            source_format="sample",
            nodes=nodes,
            edges=edges,
            description="Built-in Active Directory demo graph.",
            snapshot_id="snap-sample-corp",
        )

    def get_engine(snapshot_id: str | None = None) -> ControlGraphEngine:
        nonlocal cached_version
        sid = snapshot_id
        if not sid:
            latest = store.get_latest_snapshot()
            if latest is None:
                raise HTTPException(status_code=404, detail="No snapshots available. Load sample or import data.")
            sid = latest.id
        audit_target("snapshot", sid)
        with cache_lock:
            if monitor is not None:
                version = monitor.execute("PRAGMA data_version").fetchone()[0]
                if version != cached_version:
                    engine_cache.clear()
                    cached_version = version
                if sid in engine_cache:
                    engine_cache.move_to_end(sid)
                    return engine_cache[sid]
            try:
                meta, nodes, edges = store.load_graph(sid)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            engine = ControlGraphEngine(meta, nodes, edges)
            if monitor is not None:
                # Keep one comparison pair. In-flight readers hold their own references.
                if len(engine_cache) >= 2:
                    engine_cache.popitem(last=False)
                engine_cache[sid] = engine
            return engine

    @app.get("/api/session")
    def session(request: Request) -> dict[str, str]:
        if request.state.mode == "oidc":
            return {"role": request.state.role, "subject": request.state.subject, "mode": "oidc"}
        return {"role": request.state.role}

    @app.exception_handler(AmbiguousNode)
    @app.exception_handler(GraphConflict)
    async def graph_conflict(_request, exc: GraphConflict | AmbiguousNode) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "2.0.0",
            "snapshot_count": len(store.list_snapshots()),
        }

    @app.get("/api/catalog/edges")
    def edge_catalog() -> dict[str, Any]:
        return {
            et.value: meta.model_dump()
            for et, meta in EDGE_CATALOG.items()
        }

    # --- Snapshots ---
    @app.get("/api/snapshots")
    def list_snapshots() -> list[dict[str, Any]]:
        return [s.model_dump() for s in store.list_snapshots()]

    @app.get("/api/snapshots/compare")
    def compare_snapshots_endpoint(
        base_id: str = Query(..., description="Baseline (before) snapshot ID"),
        target_id: str = Query(..., description="Target (after) snapshot ID"),
    ) -> dict[str, Any]:
        base_engine = get_engine(base_id)
        target_engine = get_engine(target_id)
        return compare_snapshots(base_engine, target_engine)

    def _safe_slug(value: str) -> str:
        cleaned = re.sub(r"[^a-z0-9._-]+", "-", value.lower()).strip(".-")
        return cleaned[:64] or "ad"

    @app.post("/api/snapshots/create")
    def create_blank_snapshot(req: CreateSnapshotRequest) -> dict[str, Any]:
        snap_name = req.name.strip()
        snap_domain = req.domain.strip().upper()
        if not snap_name:
            raise HTTPException(status_code=400, detail="Snapshot name cannot be blank")
        if not snap_domain:
            raise HTTPException(status_code=400, detail="Domain name cannot be blank")
        meta = store.save_snapshot(
            name=snap_name,
            domain=snap_domain,
            source_format="manual",
            nodes=[],
            edges=[],
            description=req.description.strip() or "Created manually in graph editor.",
        )
        audit_target("snapshot", meta.id)
        return meta.model_dump()

    @app.post("/api/snapshots/load-sample")
    def load_sample_snapshot() -> dict[str, Any]:
        domain, nodes, edges = build_sample_dataset()
        meta = store.save_snapshot(
            name="CORP.LOCAL Enterprise Sample",
            domain=domain,
            source_format="sample",
            nodes=nodes,
            edges=edges,
            description="Built-in multi-tier enterprise Active Directory control graph with ANSSI audit scenarios.",
            snapshot_id="snap-sample-corp",
        )
        audit_target("snapshot", meta.id)
        return meta.model_dump()

    @app.post("/api/snapshots/import")
    async def import_snapshot(
        files: list[UploadFile] | None = File(default=None),
        file: UploadFile | None = File(default=None),
        name: str = Form(default=""),
        fmt: str = Form(default="auto"),
    ) -> dict[str, Any]:
        upload_list: list[UploadFile] = []
        if files:
            upload_list.extend(files)
        if file:
            upload_list.append(file)
        if not upload_list:
            raise HTTPException(status_code=400, detail="No files uploaded")

        payloads: list[tuple[str, bytes]] = []
        remaining = 100 * 1024 * 1024
        for uf in upload_list:
            data = await uf.read(remaining + 1)
            remaining -= len(data)
            if remaining < 0:
                raise HTTPException(status_code=413, detail="Upload exceeds 100 MiB")
            if data:
                payloads.append((uf.filename or "upload.csv", data))
        if not payloads:
            raise HTTPException(status_code=400, detail="Uploaded file(s) are empty")

        try:
            resolved_fmt, domain, nodes, edges = import_bundle(payloads, fmt=fmt)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Failed to parse upload: {exc}") from exc

        if not nodes:
            raise HTTPException(status_code=400, detail="No Active Directory nodes were extracted from upload")

        first_name = payloads[0][0]
        snap_name = name.strip() or (
            Path(first_name).stem if len(payloads) == 1 else f"{domain} ({len(payloads)} files)"
        )
        file_summary = ", ".join(p[0] for p in payloads[:3]) + (
            f" (+{len(payloads) - 3} more)" if len(payloads) > 3 else ""
        )
        meta = store.save_snapshot(
            name=snap_name,
            domain=domain,
            source_format=resolved_fmt,
            nodes=nodes,
            edges=edges,
            description=f"Imported from {file_summary} ({resolved_fmt})",
        )
        audit_target("snapshot", meta.id)
        return meta.model_dump()

    @app.get("/api/templates/csv", response_class=PlainTextResponse)
    def download_csv_template() -> PlainTextResponse:
        return PlainTextResponse(
            content=CSV_TEMPLATE_CONTENT,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="adcp-template.csv"'},
        )

    @app.delete("/api/snapshots/{snapshot_id}")
    def delete_snapshot(snapshot_id: str) -> dict[str, Any]:
        audit_target("snapshot", snapshot_id)
        deleted = store.delete_snapshot(snapshot_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        if snapshot_id == "snap-sample-corp" or not store.list_snapshots():
            store.set_meta("sample_dismissed", "1")
        return {"deleted": True, "id": snapshot_id}

    # --- Graph Queries ---
    @app.get("/api/graph/summary")
    def graph_summary(snapshot_id: str | None = Query(default=None)) -> dict[str, Any]:
        engine = get_engine(snapshot_id)
        return engine.summary().model_dump()

    @app.get("/api/graph/full")
    def graph_full(
        snapshot_id: str | None = Query(default=None),
        max_nodes: int = Query(default=250, ge=10, le=2000),
    ) -> dict[str, Any]:
        engine = get_engine(snapshot_id)
        total_nodes = len(engine.nodes)
        truncated = total_nodes > max_nodes
        if truncated:
            # Keep Tier-0, High-Value, and highest-degree connected objects for responsive rendering
            ranked = sorted(
                engine.nodes.values(),
                key=lambda n: (
                    0 if n.tier == Tier.TIER_0 else 1,
                    0 if n.high_value else 1,
                    -engine.graph.degree(n.id),
                    n.name.lower(),
                ),
            )[:max_nodes]
            keep_ids = {n.id for n in ranked}
            out_nodes = ranked
            out_edges = [
                e for e in engine.edges.values() if e.source in keep_ids and e.target in keep_ids
            ]
        else:
            out_nodes = list(engine.nodes.values())
            out_edges = list(engine.edges.values())

        return {
            "nodes": [n.model_dump() for n in out_nodes],
            "edges": [e.model_dump() for e in out_edges],
            "meta": {
                "query_type": "full",
                "snapshot_id": engine.meta.id,
                "domain": engine.meta.domain,
                "truncated": truncated,
                "total_nodes": total_nodes,
                "shown_nodes": len(out_nodes),
                "max_nodes": max_nodes,
            },
        }

    @app.get("/api/graph/nodes")
    def list_nodes(
        snapshot_id: str | None = Query(default=None),
        q: str = Query(default=""),
        node_type: NodeType | None = Query(default=None),
        tier: int | None = Query(default=None),
        high_value_only: bool = Query(default=False),
        limit: int = Query(default=200, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        compact: bool = Query(default=False),
    ) -> list[dict[str, Any]]:
        engine = get_engine(snapshot_id)
        if tier is not None:
            try:
                tier_enum: Tier | None = Tier(tier)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid tier value (expected 0, 1, 2, or 99)") from exc
        else:
            tier_enum = None
        nodes = engine.search_nodes(
            query=q,
            node_type=node_type,
            tier=tier_enum,
            high_value_only=high_value_only,
            offset=offset,
            limit=limit,
        )
        if compact:
            fields = {"id", "name", "node_type", "domain", "tier", "high_value"}
            return [n.model_dump(include=fields) for n in nodes]
        return [n.model_dump() for n in nodes]

    @app.get("/api/graph/node/{node_id:path}")
    def node_details(
        node_id: str,
        snapshot_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        engine = get_engine(snapshot_id)
        try:
            audit_target("node", node_id)
            return engine.get_node_details(node_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/api/graph/nodes")
    def create_node(req: NodeUpsertRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        sid = engine.meta.id
        clean_name = req.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="Entity name cannot be blank")
        node_id = (req.id or "").strip() or f"{req.node_type.value.lower()}-{uuid.uuid4().hex[:8]}"
        audit_target("node", node_id)
        if node_id in engine.nodes:
            raise HTTPException(status_code=409, detail=f"Node ID already exists: {node_id}")
        domain = (req.domain or "").strip()
        if not domain:
            domains = {n.domain for n in engine.nodes.values()}
            if len(domains) > 1 or (not domains and ", " in engine.meta.domain):
                raise HTTPException(status_code=400, detail="Select a domain for this object.")
            domain = next(iter(domains), engine.meta.domain)
        node = ADNode(
            id=node_id,
            name=clean_name,
            node_type=req.node_type,
            domain=domain,
            distinguished_name=req.distinguished_name.strip(),
            sid=req.sid.strip() if req.sid else None,
            tier=req.tier,
            high_value=req.high_value,
            enabled=req.enabled,
            ou=req.ou.strip() if req.ou else None,
            description=req.description.strip(),
            properties=req.properties,
        )
        saved = store.upsert_node(sid, node, create_only=True)
        return saved.model_dump()

    @app.put("/api/graph/node/{node_id:path}")
    def update_node(node_id: str, req: NodeUpsertRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        sid = engine.meta.id
        audit_target("node", node_id)
        if node_id not in engine.nodes:
            raise HTTPException(status_code=404, detail=f"Node not found: {node_id}")
        clean_name = req.name.strip()
        if not clean_name:
            raise HTTPException(status_code=400, detail="Entity name cannot be blank")
        existing = engine.nodes[node_id]
        changes = req.model_dump(exclude_unset=True, exclude={"snapshot_id", "id"})
        for key in ("name", "distinguished_name", "description", "ou", "sid"):
            if isinstance(changes.get(key), str):
                changes[key] = changes[key].strip()
        changes["domain"] = (req.domain or "").strip() or existing.domain
        if "tier" in changes and changes["tier"] != existing.tier:
            changes["properties"] = {**changes.get("properties", existing.properties), "tier_source": "manual"}
        updated = existing.model_copy(update=changes)
        saved = store.upsert_node(sid, updated)
        return saved.model_dump()

    @app.delete("/api/graph/node/{node_id:path}")
    def delete_node(
        node_id: str,
        snapshot_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        engine = get_engine(snapshot_id)
        sid = engine.meta.id
        audit_target("node", node_id)
        deleted = store.delete_node(sid, node_id)
        if deleted is None:
            raise HTTPException(status_code=404, detail=f"Node not found: {node_id}")
        node, edges = deleted
        return {"deleted": True, "id": node_id, "node": node, "edges": edges}

    @app.post("/api/graph/restore")
    def restore_node(req: RestoreNodeRequest) -> dict[str, Any]:
        audit_target("snapshot", req.snapshot_id)
        audit_target("node", req.node.id)
        try:
            store.restore_node(req.snapshot_id, req.node, req.edges)
        except KeyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"restored": True, "id": req.node.id}

    @app.post("/api/graph/edges")
    def create_edge(req: EdgeUpsertRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        sid = engine.meta.id
        if req.source == req.target:
            raise HTTPException(status_code=400, detail="Source and target cannot be the same entity")
        edge_id = (req.id or "").strip() or f"edge-{uuid.uuid4().hex[:8]}"
        audit_target("edge", edge_id)
        edge = ADEdge(
            id=edge_id,
            source=req.source,
            target=req.target,
            edge_type=req.edge_type,
            is_inherited=req.is_inherited,
            properties=req.properties,
        )
        try:
            saved = store.upsert_edge(sid, edge, create_only=True)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return saved.model_dump()

    @app.put("/api/graph/edge/{edge_id:path}")
    def update_edge(edge_id: str, req: EdgeUpsertRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        sid = engine.meta.id
        if edge_id not in engine.edges:
            raise HTTPException(status_code=404, detail=f"Edge not found: {edge_id}")
        if req.source == req.target:
            raise HTTPException(status_code=400, detail="Source and target cannot be the same entity")
        audit_target("edge", edge_id)
        edge = ADEdge(
            id=edge_id,
            source=req.source,
            target=req.target,
            edge_type=req.edge_type,
            is_inherited=req.is_inherited,
            properties=req.properties,
        )
        try:
            saved = store.upsert_edge(sid, edge)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return saved.model_dump()

    @app.delete("/api/graph/edge/{edge_id:path}")
    def delete_edge(
        edge_id: str,
        snapshot_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        engine = get_engine(snapshot_id)
        sid = engine.meta.id
        audit_target("edge", edge_id)
        if not store.delete_edge(sid, edge_id):
            raise HTTPException(status_code=404, detail=f"Edge not found: {edge_id}")
        return {"deleted": True, "id": edge_id}

    # --- Control-Path Analysis ---
    @app.post("/api/analysis/who-controls")
    def analysis_who_controls(req: WhoControlsRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        resolved = engine.resolve_node_id(req.target_id)
        if not resolved:
            raise HTTPException(status_code=404, detail=f"Target node not found: {req.target_id}")
        data = engine.who_controls(
            resolved,
            max_depth=req.max_depth,
            exclude_tier0_sources=req.exclude_tier0_sources,
            excluded_edge_ids=set(req.excluded_edge_ids) or None,
            allowed_categories=set(req.categories) if req.categories else None,
        )
        return data.model_dump()

    @app.post("/api/analysis/blast-radius")
    def analysis_blast_radius(req: BlastRadiusRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        resolved = engine.resolve_node_id(req.source_id)
        if not resolved:
            raise HTTPException(status_code=404, detail=f"Source node not found: {req.source_id}")
        data = engine.blast_radius(
            resolved,
            max_depth=req.max_depth,
            excluded_edge_ids=set(req.excluded_edge_ids) or None,
            allowed_categories=set(req.categories) if req.categories else None,
        )
        return data.model_dump()

    @app.post("/api/analysis/shortest-paths")
    def analysis_shortest_paths(req: ShortestPathsRequest) -> dict[str, Any]:
        engine = get_engine(req.snapshot_id)
        src = engine.resolve_node_id(req.source_id) if req.source_id else None
        tgt = engine.resolve_node_id(req.target_id) if req.target_id else None
        if req.source_id and not src:
            raise HTTPException(status_code=404, detail=f"Source node not found: {req.source_id}")
        if req.target_id and not tgt:
            raise HTTPException(status_code=404, detail=f"Target node not found: {req.target_id}")

        paths, graph_data = engine.shortest_paths(
            source_id=src,
            target_id=tgt,
            to_tier0=req.to_tier0,
            max_depth=req.max_depth,
            limit=req.limit,
            excluded_edge_ids=set(req.excluded_edge_ids) or None,
            allowed_categories=set(req.categories) if req.categories else None,
        )
        return {
            "paths": [p.model_dump() for p in paths],
            "graph": graph_data.model_dump(),
        }

    @app.get("/api/analysis/findings")
    def analysis_findings(
        snapshot_id: str | None = Query(default=None),
        excluded_edge_ids: str = Query(default=""),
        excluded_edge_id: list[str] = Query(default=[]),
    ) -> list[dict[str, Any]]:
        engine = get_engine(snapshot_id)
        legacy = {x.strip() for x in excluded_edge_ids.split(",") if x.strip()}
        excl = legacy.union(excluded_edge_id) or None
        return [f.model_dump() for f in engine.audit_findings(excluded_edge_ids=excl)]

    @app.get("/api/analysis/chokepoints")
    def analysis_chokepoints(
        snapshot_id: str | None = Query(default=None),
        limit: int = Query(default=12, ge=1, le=50),
        excluded_edge_ids: str = Query(default=""),
        excluded_edge_id: list[str] = Query(default=[]),
    ) -> list[dict[str, Any]]:
        engine = get_engine(snapshot_id)
        legacy = {x.strip() for x in excluded_edge_ids.split(",") if x.strip()}
        excl = legacy.union(excluded_edge_id) or None
        return [c.model_dump() for c in engine.find_chokepoints(limit=limit, excluded_edge_ids=excl)]

    def validated_plan(req: WhatIfRequest) -> tuple[ControlGraphEngine, list[str]]:
        engine = get_engine(req.snapshot_id)
        ids = list(dict.fromkeys(req.edge_ids_to_remove))
        if any(eid not in engine.edges for eid in ids):
            raise HTTPException(status_code=400, detail="Plan contains unknown edges. Refresh the snapshot.")
        return engine, ids

    @app.post("/api/analysis/what-if")
    @app.post("/api/remediation/preview")
    def analysis_what_if(req: WhatIfRequest) -> dict[str, Any]:
        engine, ids = validated_plan(req)
        return engine.simulate_what_if(ids).model_dump()

    @app.post("/api/remediation/apply")
    def remediation_apply(req: ApplyRemediationRequest) -> dict[str, Any]:
        """Commit staged remediations into a new hardened snapshot persisted in SQLite."""
        engine, ids = validated_plan(req)
        excl = set(ids)
        if not excl:
            raise HTTPException(status_code=400, detail="No edges staged for remediation")
        kept_edges = [e for eid, e in engine.edges.items() if eid not in excl]
        removed_count = len(engine.edges) - len(kept_edges)
        snap_name = req.new_snapshot_name.strip() or f"{engine.meta.name} (Hardened)"
        meta = store.save_snapshot(
            name=snap_name,
            domain=engine.meta.domain,
            source_format="hardened",
            nodes=list(engine.nodes.values()),
            edges=kept_edges,
            description=f"Hardened from {engine.meta.name}: {removed_count} control edge(s) removed.",
        )
        audit_target("snapshot", meta.id)
        return meta.model_dump()

    @app.post("/api/remediation/export/powershell", response_class=PlainTextResponse)
    def remediation_export_ps1(req: WhatIfRequest) -> PlainTextResponse:
        engine, ids = validated_plan(req)
        if not ids:
            raise HTTPException(status_code=400, detail="Select at least one fix to export a remediation script")
        script = generate_powershell_script(engine, ids)
        slug = _safe_slug(engine.meta.domain)
        return PlainTextResponse(
            content=script,
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{slug}-remediation.ps1"'
            },
        )

    @app.post("/api/remediation/export/runbook", response_class=PlainTextResponse)
    def remediation_export_runbook(req: WhatIfRequest) -> PlainTextResponse:
        engine, ids = validated_plan(req)
        if not ids:
            raise HTTPException(status_code=400, detail="Select at least one fix to export a change runbook")
        md = generate_change_runbook_markdown(engine, ids)
        slug = _safe_slug(engine.meta.domain)
        return PlainTextResponse(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{slug}-change-runbook.md"'
            },
        )

    @app.post("/api/remediation/export/csv", response_class=PlainTextResponse)
    def remediation_export_csv(req: WhatIfRequest) -> PlainTextResponse:
        engine, ids = validated_plan(req)
        csv_text = export_hardened_csv(engine, set(ids))
        slug = _safe_slug(engine.meta.domain)
        return PlainTextResponse(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{slug}-hardened.csv"'
            },
        )

    @app.post("/api/remediation/export/json")
    def remediation_export_json(req: WhatIfRequest) -> dict[str, Any]:
        engine, ids = validated_plan(req)
        return export_hardened_json_dict(engine, set(ids))

    # --- Exports ---
    @app.get("/api/export/csv", response_class=PlainTextResponse)
    def export_csv(snapshot_id: str | None = Query(default=None)) -> PlainTextResponse:
        engine = get_engine(snapshot_id)
        csv_text = export_hardened_csv(engine, set())
        slug = _safe_slug(engine.meta.domain)
        return PlainTextResponse(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{slug}-control-paths.csv"'
            },
        )

    @app.get("/api/export/json")
    def export_json(snapshot_id: str | None = Query(default=None)) -> JSONResponse:
        engine = get_engine(snapshot_id)
        slug = _safe_slug(engine.meta.domain)
        return JSONResponse(
            content={
                "domain": engine.meta.domain,
                "snapshot": engine.meta.model_dump(),
                "nodes": [n.model_dump() for n in engine.nodes.values()],
                "edges": [e.model_dump() for e in engine.edges.values()],
            },
            headers={
                "Content-Disposition": f'attachment; filename="{slug}-control-paths.json"'
            },
        )

    @app.get("/api/export/graphml", response_class=PlainTextResponse)
    def export_graphml(snapshot_id: str | None = Query(default=None)) -> PlainTextResponse:
        engine = get_engine(snapshot_id)
        xml = engine.export_graphml()
        slug = _safe_slug(engine.meta.domain)
        return PlainTextResponse(
            content=xml,
            media_type="application/xml",
            headers={"Content-Disposition": f'attachment; filename="{slug}-control-paths.graphml"'},
        )

    @app.get("/api/export/report", response_class=PlainTextResponse)
    def export_report(snapshot_id: str | None = Query(default=None)) -> PlainTextResponse:
        engine = get_engine(snapshot_id)
        md = engine.export_markdown_report()
        slug = _safe_slug(engine.meta.domain)
        return PlainTextResponse(
            content=md,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{slug}-audit-report.md"'},
        )

    # --- Serve compiled React frontend if present ---
    web_dist = Path(__file__).resolve().parents[2] / "web" / "dist"
    web_dist_resolved = web_dist.resolve()
    if web_dist.is_dir():
        assets_dir = web_dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str) -> FileResponse:
            if full_path:
                try:
                    target = (web_dist_resolved / full_path).resolve()
                    if target.is_relative_to(web_dist_resolved) and target.is_file():
                        return FileResponse(target)
                except OSError:
                    pass
            return FileResponse(web_dist_resolved / "index.html")

    return app


def __getattr__(name: str) -> FastAPI:
    # Keep the adcp.api:app ASGI entry point without seeding a database
    # on import by the CLI, tests, or other users of the factory.
    if name != "app":
        raise AttributeError(name)
    globals()["app"] = application = create_app(auto_seed=False)
    return application
