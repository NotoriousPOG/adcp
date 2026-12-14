"""Command-line interface for AD Control Paths v2 (adcp)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from adcp.api import create_app
from adcp.collectors.ldap_collector import collect_from_ldap
from adcp.graph import AmbiguousNode, ControlGraphEngine
from adcp.importers.parsers import import_bundle, import_from_path
from adcp.remediation import export_hardened_csv
from adcp.sample_data import build_sample_dataset
from adcp.storage import SQLiteStore

app = typer.Typer(
    name="adcp",
    help="AD Control Paths v2: Modern Active Directory control-path auditing and hardening platform.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
console = Console()


def _load_engine(db: Path, snapshot_id: str | None) -> ControlGraphEngine:
    store = SQLiteStore(db)
    sid = snapshot_id
    if not sid:
        latest = store.get_latest_snapshot()
        if not latest:
            console.print("[red]No snapshots in database. Run `adcp init-sample` or `adcp import`.[/red]")
            raise typer.Exit(code=1)
        sid = latest.id
    meta, nodes, edges = store.load_graph(sid)
    return ControlGraphEngine(meta, nodes, edges)


@app.command("init-sample")
def init_sample(
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """Seed the SQLite database with the realistic CORP.LOCAL enterprise AD sample dataset."""
    store = SQLiteStore(db)
    domain, nodes, edges = build_sample_dataset()
    meta = store.save_snapshot(
        name="CORP.LOCAL Enterprise Sample",
        domain=domain,
        source_format="sample",
        nodes=nodes,
        edges=edges,
        description="Built-in multi-tier enterprise Active Directory control graph.",
        snapshot_id="snap-sample-corp",
    )
    console.print(
        f"[green]Loaded sample snapshot[/green] [bold]{meta.id}[/bold] "
        f"({meta.domain}: {meta.node_count} nodes, {meta.edge_count} edges) into {db}"
    )


@app.command("import")
def import_data(
    paths: list[Path] = typer.Argument(..., exists=True, help="One or more files or directories to import (CSV, BloodHound JSON, LDIF, ZIP)"),
    fmt: str = typer.Option("auto", "--format", "-f", help="Format: auto, json, csv, ldif, bloodhound"),
    name: str = typer.Option("", "--name", "-n", help="Snapshot display name"),
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """Import one or more Active Directory dumps into the embedded SQLite graph store."""
    if len(paths) == 1:
        resolved_fmt, domain, nodes, edges = import_from_path(paths[0], fmt=fmt)
        default_name = paths[0].stem
        desc_src = paths[0].name
    else:
        payloads: list[tuple[str, bytes]] = []
        for p in paths:
            if p.is_dir():
                for child in sorted(p.iterdir()):
                    if child.is_file() and child.suffix.lower() in {".csv", ".json", ".ldif", ".ldf", ".zip"}:
                        payloads.append((child.name, child.read_bytes()))
            else:
                payloads.append((p.name, p.read_bytes()))
        resolved_fmt, domain, nodes, edges = import_bundle(payloads, fmt=fmt)
        default_name = f"{domain} ({len(payloads)} files)"
        desc_src = ", ".join(p.name for p in paths[:3])
    store = SQLiteStore(db)
    meta = store.save_snapshot(
        name=name or default_name,
        domain=domain,
        source_format=resolved_fmt,
        nodes=nodes,
        edges=edges,
        description=f"Imported from {desc_src} ({resolved_fmt})",
    )
    console.print(
        f"[green]Imported[/green] [bold]{meta.name}[/bold] ({meta.id}): "
        f"format={resolved_fmt}, domain={domain}, {meta.node_count} nodes, {meta.edge_count} edges"
    )


@app.command("collect")
def collect(
    server: str = typer.Option(..., "--server", "-s", help="Domain Controller hostname or IP"),
    base_dn: str = typer.Option(..., "--base-dn", "-b", help="LDAP Base DN (e.g. DC=corp,DC=local)"),
    username: str = typer.Option(..., "--username", "-u", help="Auditor bind username (DOMAIN\\user or UPN)"),
    ca_file: Path | None = typer.Option(None, "--ca-file", exists=True, dir_okay=False, help="Trusted CA bundle for LDAPS"),
    name: str = typer.Option("", "--name", "-n", help="Snapshot name"),
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """Run a read-only LDAPS directory collection for defensive control-path auditing."""
    password = typer.prompt("Auditor password", hide_input=True)
    domain, nodes, edges = collect_from_ldap(
        server=server,
        base_dn=base_dn,
        username=username,
        password=password,
        ca_file=str(ca_file) if ca_file else None,
    )
    store = SQLiteStore(db)
    meta = store.save_snapshot(
        name=name or f"{domain} LDAP Audit",
        domain=domain,
        source_format="ldap",
        nodes=nodes,
        edges=edges,
        description=f"Read-only LDAP audit from {server} ({base_dn})",
    )
    console.print(
        f"[green]Collected[/green] [bold]{meta.name}[/bold] ({meta.id}): "
        f"{meta.node_count} nodes, {meta.edge_count} control edges"
    )


@app.command("snapshots")
def list_snapshots(
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """List snapshots stored in the embedded SQLite database."""
    store = SQLiteStore(db)
    snaps = store.list_snapshots()
    table = Table(title="ADCP Snapshots")
    table.add_column("ID", style="cyan")
    table.add_column("Name", style="bold")
    table.add_column("Domain")
    table.add_column("Format")
    table.add_column("Nodes", justify="right")
    table.add_column("Edges", justify="right")
    for s in snaps:
        table.add_row(s.id, s.name, s.domain, s.source_format, str(s.node_count), str(s.edge_count))
    console.print(table)


@app.command("audit")
def audit(
    snapshot: str | None = typer.Option(None, "--snapshot", help="Snapshot ID (defaults to latest)"),
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """Display AD Control Health Score, Tier-0 exposure, top findings, and chokepoints."""
    engine = _load_engine(db, snapshot)
    s = engine.summary()
    findings = engine.audit_findings()
    chokepoints = engine.find_chokepoints(limit=6)

    score = f"{s.health_score}/100 ({s.grade})" if s.health_score is not None else "Insufficient data"
    console.print("Evidence", ", ".join(s.coverage.evidence) or "none")
    console.print("Rules without evidence", ", ".join(s.coverage.skipped_rules) or "none")
    console.print("Unresolved references", s.coverage.unresolved_references)
    for limitation in s.coverage.limitations:
        console.print(limitation)
    console.print(
        Panel.fit(
            f"[bold]{s.snapshot.domain}[/bold] ({s.snapshot.name})\n"
            f"Model score: [bold]{score}[/bold]\n"
            f"Graph: {s.total_nodes} nodes, {s.total_edges} edges | Tier-0 Assets: {s.tier0_count}\n"
            f"Tier-0 Exposure: [red][bold]{s.non_tier0_controlling_tier0}/{s.total_non_tier0_principals}[/bold][/red] "
            f"non-Tier-0 principals ({s.exposure_percent}%) have a control path to Tier 0",
            title="AD Control Paths Audit Summary",
        )
    )

    f_table = Table(title="Automated Security Findings")
    f_table.add_column("Rule", style="cyan")
    f_table.add_column("Severity")
    f_table.add_column("Category")
    f_table.add_column("Finding")
    f_table.add_column("Count", justify="right")
    for f in findings:
        color = {"critical": "red", "high": "dark_orange", "medium": "yellow", "low": "blue"}.get(f.severity.value, "white")
        f_table.add_row(f.rule_id, f"[{color}]{f.severity.value.upper()}[/{color}]", f.category, f.title, str(f.count))
    console.print(f_table)

    c_table = Table(title="Top Remediation Chokepoints (Highest Leverage Fixes)")
    c_table.add_column("Source")
    c_table.add_column("Relation", style="magenta")
    c_table.add_column("Target")
    c_table.add_column("Disconnected", justify="right", style="green")
    c_table.add_column("Impact", justify="right", style="green")
    for cp in chokepoints:
        c_table.add_row(
            cp.source_name,
            cp.edge_type.value,
            cp.target_name,
            str(cp.principals_disconnected),
            f"{cp.impact_percent}%",
        )
    console.print(c_table)


def _resolve_required(engine: ControlGraphEngine, selector: str) -> str:
    try:
        result = engine.resolve_node_id(selector)
    except AmbiguousNode as exc:
        raise typer.BadParameter(str(exc)) from exc
    if result is None:
        raise typer.BadParameter("No matching object. Check the name or object ID.")
    return result


@app.command("who-controls")
def who_controls_cmd(
    target: str = typer.Argument(..., help="Target node name or ID (e.g. 'Domain Admins' or 'CEO Mailbox')"),
    max_depth: int = typer.Option(6, "--max-depth", "-d"),
    include_tier0: bool = typer.Option(False, "--include-tier0", help="Include trusted Tier-0 sources"),
    snapshot: str | None = typer.Option(None, "--snapshot"),
    db: Path = typer.Option(Path("adcp.db"), "--db"),
) -> None:
    """Classic ANSSI query: show all principals that can control a target asset."""
    engine = _load_engine(db, snapshot)
    target_id = _resolve_required(engine, target)
    data = engine.who_controls(target_id, max_depth=max_depth, exclude_tier0_sources=not include_tier0)
    console.print(
        f"[bold]Who controls {engine.nodes[target_id].name}?[/bold] "
        f"({len(data.nodes)} nodes, {len(data.edges)} edges)"
    )
    table = Table()
    table.add_column("Principal / Object")
    table.add_column("Type")
    table.add_column("Tier")
    for n in sorted(data.nodes, key=lambda x: (int(x.tier.value), x.name)):
        if n.id == target_id:
            continue
        table.add_row(n.name, n.node_type.value, f"Tier {n.tier.value}")
    console.print(table)


@app.command("paths")
def paths_cmd(
    source: str | None = typer.Option(None, "--from", help="Source principal name/ID"),
    target: str | None = typer.Option(None, "--to", help="Target node name/ID (defaults to any Tier 0)"),
    limit: int = typer.Option(20, "--limit", "-l"),
    snapshot: str | None = typer.Option(None, "--snapshot"),
    db: Path = typer.Option(Path("adcp.db"), "--db"),
) -> None:
    """List shortest control paths between nodes or from non-Tier-0 principals to Tier 0."""
    engine = _load_engine(db, snapshot)
    src_id = _resolve_required(engine, source) if source is not None else None
    tgt_id = _resolve_required(engine, target) if target is not None else None
    found_paths, _ = engine.shortest_paths(source_id=src_id, target_id=tgt_id, to_tier0=(tgt_id is None), limit=limit)
    if not found_paths:
        console.print("[green]No control paths found matching criteria.[/green]")
        return
    for p in found_paths:
        hops = []
        for idx, nid in enumerate(p.nodes):
            hops.append(f"[bold]{engine.nodes[nid].name}[/bold]")
            if idx < len(p.edge_types):
                hops.append(f"-[magenta]{p.edge_types[idx].value}[/magenta]->")
        console.print(" ".join(hops))


@app.command("export")
def export_cmd(
    output: Path = typer.Argument(..., help="Output file path"),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Format: markdown, csv, graphml, json"),
    snapshot: str | None = typer.Option(None, "--snapshot"),
    db: Path = typer.Option(Path("adcp.db"), "--db"),
) -> None:
    """Export audit report (Markdown) or control graph (CSV / GraphML / JSON)."""
    engine = _load_engine(db, snapshot)
    f_lower = fmt.lower()
    if f_lower in {"md", "markdown"}:
        content = engine.export_markdown_report()
    elif f_lower == "csv":
        content = export_hardened_csv(engine, set())
    elif f_lower == "graphml":
        content = engine.export_graphml()
    elif f_lower == "json":
        payload = {
            "domain": engine.meta.domain,
            "snapshot": engine.meta.model_dump(),
            "nodes": [n.model_dump() for n in engine.nodes.values()],
            "edges": [e.model_dump() for e in engine.edges.values()],
        }
        content = json.dumps(payload, indent=2)
    else:
        console.print(f"[red]Unsupported export format: {fmt}[/red]")
        raise typer.Exit(code=1)

    def private_file(path: str, flags: int) -> int:
        return os.open(path, flags, 0o600)

    with open(output, "w", encoding="utf-8", newline="", opener=private_file) as stream:
        stream.write(content)
    console.print(f"[green]Exported[/green] {fmt} to {output}")


@app.command("delete")
def delete_snapshot_cmd(
    snapshot_id: str | None = typer.Argument(default=None, help="Snapshot ID to delete (e.g. snap-sample-corp)"),
    all_snapshots: bool = typer.Option(False, "--all", help="Delete all snapshots from the database"),
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """Delete a snapshot (such as the demo dataset) from the embedded SQLite store."""
    store = SQLiteStore(db)
    if all_snapshots:
        count = store.clear_all_snapshots()
        store.set_meta("sample_dismissed", "1")
        console.print(f"[green]Deleted {count} snapshot(s)[/green] from {db}")
        return
    if not snapshot_id:
        console.print("[red]Provide a snapshot ID or pass --all.[/red]")
        raise typer.Exit(code=1)
    if not store.delete_snapshot(snapshot_id):
        console.print(f"[red]Snapshot not found: {snapshot_id}[/red]")
        raise typer.Exit(code=1)
    if snapshot_id == "snap-sample-corp" or not store.list_snapshots():
        store.set_meta("sample_dismissed", "1")
    console.print(f"[green]Deleted snapshot[/green] [bold]{snapshot_id}[/bold]")


@app.command("serve")
def serve(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port", "-p"),
    no_sample: bool = typer.Option(True, "--no-sample/--sample", help="Start without sample data by default"),
    db: Path = typer.Option(Path("adcp.db"), "--db", help="Path to SQLite database"),
) -> None:
    """Start the FastAPI backend and interactive web UI server."""
    oidc = os.environ.get("ADCP_AUTH_MODE") == "oidc"
    if oidc and host not in {"localhost", "127.0.0.1", "::1"}:
        raise typer.BadParameter("OIDC requires a loopback listener behind a local HTTPS proxy.")
    if not oidc and not (os.environ.get("ADCP_ADMIN_PASSWORD") or os.environ.get("ADCP_READER_PASSWORD")):
        raise typer.BadParameter("Configure ADCP_ADMIN_PASSWORD or ADCP_READER_PASSWORD before serving.")
    if host not in {"localhost", "127.0.0.1", "::1"} and not os.environ.get("ADCP_PUBLIC_ORIGIN"):
        raise typer.BadParameter("Use a loopback host or configure ADCP_PUBLIC_ORIGIN behind an HTTPS proxy.")
    try:
        fastapi_app = create_app(db_path=db, auto_seed=not no_sample)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"[green]Starting AD Control Paths v2[/green] at http://{host}:{port}")
    uvicorn.run(fastapi_app, host=host, port=port, access_log=False,
                proxy_headers=bool(os.environ.get("ADCP_PUBLIC_ORIGIN")), forwarded_allow_ips="127.0.0.1,::1")


if __name__ == "__main__":
    app()
