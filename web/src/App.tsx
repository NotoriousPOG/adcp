import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Database,
  Download,
  FileCode2,
  GitBranch,
  GitCompareArrows,
  GitFork,
  Mail,
  Network,
  Play,
  Plus,
  RotateCcw,
  Save,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  Undo2,
  Upload,
  UserRound,
  X,
} from "lucide-react";
import { api } from "./api";
import { NodeSelect } from "./components/NodeSelect";
import { LatestRequest } from "./latestRequest";
import { ChokepointsView } from "./components/ChokepointsView";
import { CompareView } from "./components/CompareView";
import { EdgeModal } from "./components/EdgeModal";
import { EntityModal } from "./components/EntityModal";
import { FindingsView } from "./components/FindingsView";
import { GraphCanvas, type LayoutName } from "./components/GraphCanvas";
import { ImportModal } from "./components/ImportModal";
import { InspectorPanel } from "./components/InspectorPanel";
import type {
  ADEdge,
  ADNode,
  NodeOption,
  AuditFinding,
  Chokepoint,
  ControlGraphData,
  ControlPath,
  EdgeCategory,
  EdgeMetadata,
  GraphSummary,
  SnapshotMeta,
  WhatIfResult,
} from "./types";

type ActiveTab = "explorer" | "findings" | "chokepoints" | "compare";
type QueryMode = "shortest_paths" | "who_controls" | "blast_radius" | "full";
type PresetId = "tier0" | "domain_admins" | "ceo_emails" | "dc01" | "full" | "custom";

type UndoDeleteEntry =
  | {
      kind: "node";
      snapshotId: string;
      node: ADNode;
      incidentEdges: ADEdge[];
      label: string;
    }
  | {
      kind: "edge";
      snapshotId: string;
      edge: ADEdge;
      label: string;
    };

const ALL_CATEGORIES: EdgeCategory[] = [
  "ACL",
  "Group",
  "GPO",
  "Delegation",
  "LocalAdmin",
  "ADCS",
  "Exchange",
  "Hierarchy",
];

export default function App() {
  const [subject, setSubject] = useState<string>();
  const [role, setRole] = useState<"admin" | "reader" | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("explorer");
  const [activePreset, setActivePreset] = useState<PresetId>("tier0");
  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [activeSnapshotId, setSnapshotId] = useState<string | undefined>(undefined);
  const [compareBaseId, setCompareBaseId] = useState<string | undefined>(undefined);
  const [compareTargetId, setCompareTargetId] = useState<string | undefined>(undefined);
  const [undoEntry, setUndoEntry] = useState<UndoDeleteEntry | null>(null);
  const [undoBusy, setUndoBusy] = useState(false);
  const [edgeCatalog, setEdgeCatalog] = useState<Record<string, EdgeMetadata>>({});

  // Data state
  const [summary, setSummary] = useState<GraphSummary | null>(null);
  const [allNodes, setAllNodes] = useState<NodeOption[]>([]);
  const [findings, setFindings] = useState<AuditFinding[]>([]);
  const [chokepoints, setChokepoints] = useState<Chokepoint[]>([]);

  // Graph Explorer query state
  const [queryMode, setQueryMode] = useState<QueryMode>("shortest_paths");
  const [sourceNodeId, setSourceNodeId] = useState<string>("");
  const [targetNodeId, setTargetNodeId] = useState<string>("");
  const [maxDepth, setMaxDepth] = useState<number>(6);
  const [excludeTier0Sources, setExcludeTier0Sources] = useState<boolean>(true);
  const [selectedCategories, setSelectedCategories] = useState<EdgeCategory[]>([]);
  const [layout, setLayout] = useState<LayoutName>("dagre");

  // Active graph & selection state
  const [graphData, setGraphData] = useState<ControlGraphData | null>(null);
  const [paths, setPaths] = useState<ControlPath[]>([]);
  const [activePathIndex, setActivePathIndex] = useState<number | null>(null);
  const [selectedNode, setSelectedNode] = useState<NodeOption | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<ADEdge | null>(null);
  const [loadingGraph, setLoadingGraph] = useState(false);

  // Staged Remediation Plan state
  const [revokedEdgeIds, setRevokedEdgeIds] = useState<string[]>([]);
  const [whatIfResult, setWhatIfResult] = useState<WhatIfResult | null>(null);
  const [savingSnapshot, setSavingSnapshot] = useState(false);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  // Responsive drawer & modal state
  const [queryDrawerOpen, setQueryDrawerOpen] = useState(false);
  const [inspectorDrawerOpen, setInspectorDrawerOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [entityModalOpen, setEntityModalOpen] = useState(false);
  const [editingNode, setEditingNode] = useState<ADNode | null>(null);
  const [edgeModalOpen, setEdgeModalOpen] = useState(false);
  const [editingEdge, setEditingEdge] = useState<ADEdge | null>(null);
  const [edgeDefaultSourceId, setEdgeDefaultSourceId] = useState<string | undefined>(undefined);
  const [edgeDefaultTargetId, setEdgeDefaultTargetId] = useState<string | undefined>(undefined);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [revision, setRevision] = useState(0);
  const activeId = useRef<string | undefined>(undefined);
  const [queryRequest] = useState(() => new LatestRequest());
  const [auditRequest] = useState(() => new LatestRequest());

  const setActiveSnapshotId = useCallback((id: string | undefined, full = false) => {
    activeId.current = id;
    queryRequest.cancel();
    auditRequest.cancel();
    setSnapshotId(id);
    setSourceNodeId("");
    setTargetNodeId("");
    setSelectedCategories([]);
    setQueryMode(full ? "full" : "shortest_paths");
    setActivePreset(full ? "full" : "tier0");
    setRevokedEdgeIds([]);
    setSelectedNode(null);
    setSelectedEdge(null);
    setGraphData(null);
    setPaths([]);
    setSummary(null);
    setAllNodes([]);
    setFindings([]);
    setChokepoints([]);
    setWhatIfResult(null);
    setLoadingGraph(false);
    setConfirmDelete(false);
    setErrorMsg(null);
    setRevision((value) => value + 1);
  }, [queryRequest, auditRequest]);

  useEffect(() => {
    // Recheck the server session before displaying a back/forward cache entry.
    const recheck = (event: PageTransitionEvent) => {
      if (event.persisted) window.location.reload();
    };
    window.addEventListener("pageshow", recheck);
    return () => window.removeEventListener("pageshow", recheck);
  }, []);

  useEffect(() => {
    let cancelled = false;
    Promise.all([api.getEdgeCatalog(), api.listSnapshots(), api.session()])
      .then(([cat, snaps, session]) => {
        if (cancelled) return;
        setRole(session.role);
        setSubject(session.mode === "oidc" ? session.subject : undefined);
        setEdgeCatalog(cat);
        if (activeId.current) return;
        setSnapshots(snaps);
        if (snaps.length > 0) setActiveSnapshotId(snaps[0].id);
      })
      .catch((err) => {
        if (!cancelled) setErrorMsg(err instanceof Error ? err.message : String(err));
      });
    return () => { cancelled = true; };
  }, [setActiveSnapshotId]);

  useEffect(() => {
    if (!activeSnapshotId) return;
    const controller = new AbortController();
    api.listNodes(activeSnapshotId, controller.signal)
      .then((nodes) => {
        if (!controller.signal.aborted && activeId.current === activeSnapshotId) setAllNodes(nodes);
      })
      .catch((err) => {
        if (!controller.signal.aborted) setErrorMsg(err instanceof Error ? err.message : String(err));
      });
    return () => controller.abort();
  }, [activeSnapshotId, revision]);

  useEffect(() => {
    if (!activeSnapshotId) return;
    setWhatIfResult(null);
    auditRequest.run(
      () => Promise.all([
        api.getSummary(activeSnapshotId),
        api.getFindings(activeSnapshotId, revokedEdgeIds),
        api.getChokepoints(activeSnapshotId, revokedEdgeIds),
        revokedEdgeIds.length ? api.previewRemediation(revokedEdgeIds, activeSnapshotId) : null,
      ]),
      ([sum, finds, cps, sim]) => {
        setSummary(sum);
        setFindings(finds);
        setChokepoints(cps);
        setWhatIfResult(sim);
      },
      (err) => setErrorMsg(err instanceof Error ? err.message : String(err))
    );
    return () => auditRequest.cancel();
  }, [activeSnapshotId, revokedEdgeIds, revision, auditRequest]);

  const executeQuery = useCallback(
    async (override?: {
      mode?: QueryMode;
      sourceId?: string;
      targetId?: string;
      depth?: number;
      excludeT0?: boolean;
      categories?: EdgeCategory[];
      revoked?: string[];
    }) => {
      if (!activeSnapshotId || activeSnapshotId !== activeId.current) return;
      const mode = override?.mode ?? queryMode;
      const src = override?.sourceId !== undefined ? override.sourceId : sourceNodeId;
      const tgt = override?.targetId !== undefined ? override.targetId : targetNodeId;
      const depth = override?.depth ?? maxDepth;
      const exclT0 = override?.excludeT0 ?? excludeTier0Sources;
      const cats = override?.categories ?? selectedCategories;
      const revoked = override?.revoked ?? revokedEdgeIds;

      setLoadingGraph(true);
      setErrorMsg(null);
      setActivePathIndex(null);

      const filters = {
        max_depth: depth,
        excluded_edge_ids: revoked,
        categories: cats.length > 0 ? cats : undefined,
        snapshot_id: activeSnapshotId,
      };
      await queryRequest.run(
        async () => {
          if (mode === "full") {
            return { graph: await api.getFullGraph(activeSnapshotId, 250), paths: [] };
          }
          if (mode === "who_controls") {
            if (!tgt) throw new Error("Select a target object.");
            const graph = await api.whoControls({
              ...filters, target_id: tgt, exclude_tier0_sources: exclT0,
            });
            return { graph, paths: [] };
          }
          if (mode === "blast_radius") {
            const source = src;
            if (!source) throw new Error("Select a source object.");
            const graph = await api.blastRadius({ ...filters, source_id: source });
            return { graph, paths: [] };
          }
          return api.shortestPaths({
            ...filters, source_id: src || null, target_id: tgt || null, to_tier0: !tgt, limit: 40,
          });
        },
        ({ graph, paths }) => {
          setGraphData(graph);
          setPaths(paths);
        },
        (err) => {
          setGraphData(null);
          setPaths([]);
          setErrorMsg(err instanceof Error ? err.message : String(err));
        },
        () => setLoadingGraph(false)
      );
    },
    [
      activeSnapshotId,
      queryRequest,
      queryMode,
      sourceNodeId,
      targetNodeId,
      maxDepth,
      excludeTier0Sources,
      selectedCategories,
      revokedEdgeIds,
    ]
  );

  useEffect(() => {
    if (activeSnapshotId) {
      executeQuery();
    }
    return () => queryRequest.cancel();
  }, [activeSnapshotId, revokedEdgeIds, revision, queryRequest]);

  const toggleCategory = (cat: EdgeCategory) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  };

  const toggleRevokeEdge = (edgeId: string) => {
    setRevokedEdgeIds((prev) =>
      prev.includes(edgeId) ? prev.filter((id) => id !== edgeId) : [...prev, edgeId]
    );
  };

  const addRevokedEdges = (edgeIds: string[]) => {
    setRevokedEdgeIds((prev) => Array.from(new Set([...prev, ...edgeIds])));
  };

  const handleSaveHardenedSnapshot = async () => {
    if (!activeSnapshotId || revokedEdgeIds.length === 0) return;
    setSavingSnapshot(true);
    setErrorMsg(null);
    try {
      const prevSnapshotId = activeSnapshotId;
      const baseName = summary?.snapshot.name ?? "Snapshot";
      const created = await api.applyRemediation(
        revokedEdgeIds,
        `${baseName} (Hardened)`,
        activeSnapshotId
      );
      const snaps = await api.listSnapshots();
      setSnapshots(snaps);
      if (activeId.current !== prevSnapshotId) return;
      setCompareBaseId(prevSnapshotId);
      setCompareTargetId(created.id);
      setActiveSnapshotId(created.id);
      setNoticeMsg(
        `Saved hardened snapshot "${created.name}" (${created.edge_count} edges).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingSnapshot(false);
    }
  };

  const handleExportPlanFile = async (kind: "powershell" | "runbook" | "csv" | "json") => {
    if (revokedEdgeIds.length === 0) return;
    setErrorMsg(null);
    try {
      await api.downloadRemediationFile(
        kind,
        revokedEdgeIds,
        activeSnapshotId,
        summary?.snapshot.domain ?? "ad"
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteCurrentSnapshot = async () => {
    if (!activeSnapshotId) return;
    setErrorMsg(null);
    try {
      const deletedName = snapshots.find((s) => s.id === activeSnapshotId)?.name ?? activeSnapshotId;
      await api.deleteSnapshot(activeSnapshotId);
      const remaining = await api.listSnapshots();
      setSnapshots(remaining);
      setConfirmDelete(false);
      if (activeId.current === activeSnapshotId) setActiveSnapshotId(remaining[0]?.id);
      setNoticeMsg(`Deleted snapshot "${deletedName}".`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleLoadSample = async () => {
    setErrorMsg(null);
    try {
      const snap = await api.loadSampleSnapshot();
      const snaps = await api.listSnapshots();
      setSnapshots(snaps);
      if (activeId.current === activeSnapshotId) setActiveSnapshotId(snap.id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCreateBlankGraph = async () => {
    setErrorMsg(null);
    try {
      const snap = await api.createBlankSnapshot("Custom AD Graph", "CORP.LOCAL");
      const snaps = await api.listSnapshots();
      setSnapshots(snaps);
      if (activeId.current !== activeSnapshotId) return;
      setActiveSnapshotId(snap.id, true);
      setNoticeMsg('Created blank graph "Custom AD Graph". Use + Entity and + Relation to model your directory.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const refreshAfterGraphEdit = async (switchToFull = false) => {
    if (activeSnapshotId !== activeId.current) return;
    if (switchToFull) {
      setActivePreset("full");
      setQueryMode("full");
    }
    setRevision((value) => value + 1);
    const snaps = await api.listSnapshots();
    if (activeSnapshotId === activeId.current) setSnapshots(snaps);
  };

  useEffect(() => {
    if (!undoEntry || undoBusy) return;
    const timer = window.setTimeout(() => setUndoEntry(null), 15000);
    return () => window.clearTimeout(timer);
  }, [undoEntry, undoBusy]);

  const handleDeleteNode = async (nodeId: string) => {
    if (!activeSnapshotId) return;
    setErrorMsg(null);
    try {
      const { node, edges } = await api.deleteNode(nodeId, activeSnapshotId);
      if (activeId.current !== activeSnapshotId) return;
      setSelectedNode(null);
      setSelectedEdge(null);
      const incident = new Set(edges.map((edge) => edge.id));
      setRevokedEdgeIds((prev) => prev.filter((id) => !incident.has(id)));
      const suffix = edges.length ? ` and ${edges.length} relation${edges.length === 1 ? "" : "s"}` : "";
      setUndoEntry({
        kind: "node",
        snapshotId: activeSnapshotId,
        node,
        incidentEdges: edges,
        label: `Deleted "${node.name}"${suffix}`,
      });
      if (nodeId === sourceNodeId) setSourceNodeId("");
      if (nodeId === targetNodeId) setTargetNodeId("");
      await refreshAfterGraphEdit(nodeId === sourceNodeId || nodeId === targetNodeId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteEdge = async (edgeId: string) => {
    if (!activeSnapshotId) return;
    setErrorMsg(null);
    try {
      const existingEdge =
        (selectedEdge?.id === edgeId ? selectedEdge : null) ??
        graphData?.edges.find((e) => e.id === edgeId) ??
        null;

      await api.deleteEdge(edgeId, activeSnapshotId);
      if (activeId.current !== activeSnapshotId) return;
      setSelectedEdge(null);
      setRevokedEdgeIds((prev) => prev.filter((id) => id !== edgeId));
      if (existingEdge) {
        const srcName = allNodes.find((n) => n.id === existingEdge.source)?.name ?? existingEdge.source;
        const tgtName = allNodes.find((n) => n.id === existingEdge.target)?.name ?? existingEdge.target;
        setUndoEntry({
          kind: "edge",
          snapshotId: activeSnapshotId,
          edge: existingEdge,
          label: `Deleted ${existingEdge.edge_type} (${srcName} to ${tgtName})`,
        });
      }
      await refreshAfterGraphEdit(false);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUndoDelete = async () => {
    if (!undoEntry || undoBusy) return;
    setUndoBusy(true);
    setErrorMsg(null);
    try {
      if (undoEntry.kind === "node") {
        await api.restoreNode(undoEntry.snapshotId, undoEntry.node, undoEntry.incidentEdges);
      } else {
        const e = undoEntry.edge;
        await api.createEdge({
          id: e.id,
          source: e.source,
          target: e.target,
          edge_type: e.edge_type,
          is_inherited: e.is_inherited,
          properties: e.properties,
          snapshot_id: undoEntry.snapshotId,
        });
      }
      setUndoEntry((current) => current === undoEntry ? null : current);
      if (undoEntry.snapshotId === activeSnapshotId) {
        await refreshAfterGraphEdit(false);
      } else {
        const snaps = await api.listSnapshots();
        setSnapshots(snaps);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setUndoBusy(false);
    }
  };

  const runPreset = (preset: "tier0" | "domain_admins" | "ceo_emails" | "dc01" | "full") => {
    const candidates = preset === "domain_admins"
      ? allNodes.filter((n) => n.name.toLowerCase() === "domain admins")
      : preset === "ceo_emails"
        ? allNodes.filter((n) => n.node_type === "Mailbox")
        : preset === "dc01"
          ? allNodes.filter((n) => n.name.toLowerCase().includes("dc01"))
          : [];
    if (preset !== "tier0" && preset !== "full" && candidates.length !== 1) {
      queryRequest.cancel();
      setGraphData(null);
      setPaths([]);
      setLoadingGraph(false);
      setSelectedNode(null);
      setSelectedEdge(null);
      setActivePreset("custom");
      setQueryMode("who_controls");
      setTargetNodeId("");
      setQueryDrawerOpen(true);
      setErrorMsg(candidates.length
        ? "Multiple objects match. Choose a target by domain and name."
        : "No matching object is available. Check the snapshot and choose a target.");
      return;
    }
    setActivePreset(preset);
    setSelectedNode(null);
    setSelectedEdge(null);
    setSelectedCategories([]);
    setQueryDrawerOpen(false);
    if (preset === "tier0") {
      setQueryMode("shortest_paths");
      setSourceNodeId("");
      setTargetNodeId("");
      executeQuery({ mode: "shortest_paths", sourceId: "", targetId: "", categories: [] });
    } else if (preset !== "full") {
      const target = candidates[0].id;
      setQueryMode("who_controls");
      setTargetNodeId(target);
      executeQuery({ mode: "who_controls", targetId: target, excludeT0: true, categories: [] });
    } else {
      setQueryMode("full");
      executeQuery({ mode: "full", categories: [] });
    }
  };

  const highlightedPath = activePathIndex !== null ? paths[activePathIndex] : null;
  const exportQs = activeSnapshotId ? `?snapshot_id=${encodeURIComponent(activeSnapshotId)}` : "";

  const domains = useMemo(() => {
    const available = new Set(allNodes.map((node) => node.domain));
    if (!available.size && summary?.snapshot.domain) return summary.snapshot.domain.split(", ");
    return [...available].sort();
  }, [allNodes, summary?.snapshot.domain]);

  const sortedNodes = useMemo(
    () => [...allNodes].sort((a, b) => a.tier - b.tier || a.name.localeCompare(b.name)),
    [allNodes]
  );

  const effectiveScore = whatIfResult ? whatIfResult.after_health_score : summary?.health_score ?? null;
  const scoreDotColor =
    effectiveScore === null ? "bg-[#828A97]" : effectiveScore >= 75
      ? "bg-[#30A46C]"
      : effectiveScore >= 50
        ? "bg-[#E5A93C]"
        : "bg-[#E5484D]";

  const presetItems: Array<{ id: Exclude<PresetId, "custom">; label: string; icon: typeof GitFork }> = [
    { id: "tier0", label: "Shortest paths to Tier 0", icon: GitFork },
    { id: "domain_admins", label: "Controllers of Domain Admins", icon: ShieldAlert },
    { id: "ceo_emails", label: "Reported mailbox paths", icon: Mail },
    { id: "dc01", label: "Controllers of DC01", icon: Shield },
    { id: "full", label: "Directory topology", icon: Network },
  ];

  const queryPanelContent = (
    <div className="flex h-full flex-col bg-[#111215]">
      <div className="flex items-center justify-between border-b border-[#22242C] px-3.5 py-2.5 lg:hidden">
        <h2 className="text-sm font-semibold text-[#F4F4F5]">Queries</h2>
        <button
          onClick={() => setQueryDrawerOpen(false)}
          aria-label="Close query controls"
          className="flex h-9 w-9 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 space-y-5 overflow-y-auto p-3.5 text-[13px]">
        {snapshots.length > 0 && (
          <div className="border-b border-[#22242C] pb-4 sm:hidden">
            <label htmlFor="mobile-snapshot-select" className="mb-1.5 block text-xs font-semibold text-[#9CA3AF]">
              Active Snapshot
            </label>
            <div className="flex items-center gap-1.5">
              <select
                id="mobile-snapshot-select"
                value={activeSnapshotId ?? ""}
                onChange={(e) => {
                  setActiveSnapshotId(e.target.value);
                }}
                className="h-9 min-w-0 flex-1 rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-xs text-[#D4D4D8]"
              >
                {snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.node_count}n · {s.edge_count}e)
                  </option>
                ))}
              </select>
              <button data-admin=""
                onClick={() => { if (window.confirm("Delete the active snapshot?")) handleDeleteCurrentSnapshot(); }}
                aria-label="Delete active snapshot"
                title="Delete active snapshot"
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[5px] border border-[#22242C] bg-[#18191E] text-[#9CA3AF] hover:text-[#E5484D]"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
        {summary && (
          <p className="px-2 text-xs leading-5 text-[#9CA3AF]">
            {summary.coverage.status === "insufficient" ? "Insufficient data for a grade." : "Partial evidence."}
            {" "}Paths are estimates. See Findings for coverage.
          </p>
        )}
        <div>
          <h2 className="mb-1.5 px-2 text-xs font-semibold text-[#9CA3AF]">Saved Views</h2>
          <div className="space-y-0.5">
            {presetItems.map((item) => {
              const Icon = item.icon;
              const isActive = activePreset === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => runPreset(item.id)}
                  className={`flex min-h-9 w-full items-center gap-2.5 rounded-[5px] px-2.5 py-1.5 text-left transition-colors ${
                    isActive
                      ? "bg-[#18191E] font-medium text-[#F4F4F5]"
                      : "text-[#9CA3AF] hover:bg-[#18191E]/60 hover:text-[#F4F4F5]"
                  }`}
                >
                  <Icon
                    className={`h-3.5 w-3.5 shrink-0 ${
                      isActive ? "text-[#F4F4F5]" : "text-[#828A97]"
                    }`}
                  />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-3 border-t border-[#22242C] pt-4">
          <h2 className="text-xs font-semibold text-[#9CA3AF]">Query Builder</h2>

          <div>
            <label htmlFor="query-mode-select" className="mb-1 block text-xs text-[#9CA3AF]">
              Mode
            </label>
            <select
              id="query-mode-select"
              value={queryMode}
              onChange={(e) => {
                setActivePreset("custom");
                setQueryMode(e.target.value as QueryMode);
              }}
              className="min-h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 py-1.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
            >
              <option value="shortest_paths">Shortest control paths</option>
              <option value="who_controls">Incoming controllers (reverse)</option>
              <option value="blast_radius">Outgoing blast radius (forward)</option>
              <option value="full">Full directory topology</option>
            </select>
          </div>

          {(queryMode === "shortest_paths" || queryMode === "blast_radius") && (
            <div>
              <label htmlFor="query-source-select" className="mb-1 block text-xs text-[#9CA3AF]">
                Source {queryMode === "shortest_paths" ? "(optional)" : ""}
              </label>
              <NodeSelect
                key={activeSnapshotId}
                id="query-source-select"
                label="source"
                value={sourceNodeId}
                nodes={sortedNodes}
                placeholder={queryMode === "shortest_paths" ? "Any non-Tier-0 principal" : "Select a source"}
                onChange={(id) => {
                  setActivePreset("custom");
                  setSourceNodeId(id);
                }}
              />
            </div>
          )}

          {(queryMode === "shortest_paths" || queryMode === "who_controls") && (
            <div>
              <label htmlFor="query-target-select" className="mb-1 block text-xs text-[#9CA3AF]">
                Target {queryMode === "shortest_paths" ? "(optional)" : ""}
              </label>
              <NodeSelect
                key={activeSnapshotId}
                id="query-target-select"
                label="target"
                value={targetNodeId}
                nodes={sortedNodes}
                placeholder={queryMode === "shortest_paths" ? "Any Tier-0 asset" : "Select a target"}
                onChange={(id) => {
                  setActivePreset("custom");
                  setTargetNodeId(id);
                }}
              />
            </div>
          )}

          {queryMode !== "full" && (
            <div>
              <div className="mb-1 flex justify-between text-xs text-[#9CA3AF]">
                <label htmlFor="query-depth-range">Max hops</label>
                <span className="tabular-nums text-[#F4F4F5]">{maxDepth}</span>
              </div>
              <input
                id="query-depth-range"
                type="range"
                min={1}
                max={10}
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
                className="h-5 w-full accent-[#E4E4E7]"
              />
            </div>
          )}

          {queryMode === "who_controls" && (
            <label className="flex min-h-9 items-center gap-2 text-xs text-[#D4D4D8]">
              <input
                type="checkbox"
                checked={excludeTier0Sources}
                onChange={(e) => setExcludeTier0Sources(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-[#323540] bg-[#09090B] accent-[#E4E4E7]"
              />
              Exclude trusted Tier-0 principals
            </label>
          )}

          {queryMode !== "full" && (
            <div>
              <div className="mb-1.5 text-xs text-[#9CA3AF]">Relation filter</div>
              <div className="flex flex-wrap gap-1">
                {ALL_CATEGORIES.map((cat) => {
                  const active = selectedCategories.includes(cat);
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => toggleCategory(cat)}
                      aria-pressed={active}
                      className={`rounded-[4px] border px-2 py-1 text-xs transition-colors ${
                        active
                          ? "border-[#52525B] bg-[#202229] font-medium text-[#F4F4F5]"
                          : "border-[#22242C] bg-[#09090B] text-[#9CA3AF] hover:border-[#323540] hover:text-[#F4F4F5]"
                      }`}
                    >
                      {cat}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => {
              setQueryDrawerOpen(false);
              executeQuery();
            }}
            disabled={loadingGraph}
            className="flex min-h-9 w-full items-center justify-center gap-1.5 rounded-[5px] bg-[#E4E4E7] px-3 py-1.5 text-[13px] font-medium text-[#09090B] transition-colors hover:bg-[#FFFFFF] disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {loadingGraph ? "Running..." : "Run Query"}
          </button>
        </div>

        <div className="border-t border-[#22242C] pt-4">
          <label htmlFor="graph-layout-select" className="mb-1.5 block text-xs font-semibold text-[#9CA3AF]">
            Layout
          </label>
          <select
            id="graph-layout-select"
            value={layout}
            onChange={(e) => setLayout(e.target.value as LayoutName)}
            className="min-h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 py-1.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
          >
            <option value="dagre">Hierarchical (Left to Right)</option>
            <option value="cose">Force-Directed</option>
            <option value="concentric">Concentric (Tier-0 Core)</option>
            <option value="breadthfirst">Breadth-First Tree</option>
          </select>
        </div>
      </div>
    </div>
  );

  return (
    <div data-access={role ?? "pending"} className="flex h-dvh flex-col overflow-hidden bg-[#09090B] text-[#F4F4F5]">
      {/* Quiet Single-Row Enterprise Top Bar */}
      <header className="shrink-0 border-b border-[#22242C] bg-[#111215]">
        <div className="flex h-12 items-center justify-between gap-3 px-3 sm:px-4">
          {/* Left: Quiet Brand + Inline Tabs */}
          <div className="flex h-full min-w-0 items-center gap-5">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 shrink-0 text-[#E5A93C]" />
              <h1 className="truncate text-sm font-semibold tracking-tight text-[#F4F4F5]">
                AD Control Paths
              </h1>
            </div>

            <nav aria-label="Primary sections" className="hidden h-full items-center gap-1 md:flex">
              <button
                onClick={() => setActiveTab("explorer")}
                className={`relative flex h-full items-center gap-1.5 whitespace-nowrap px-2.5 text-[13px] font-medium transition-colors ${
                  activeTab === "explorer"
                    ? "text-[#F4F4F5]"
                    : "text-[#9CA3AF] hover:text-[#F4F4F5]"
                }`}
              >
                Graph
                {activeTab === "explorer" && (
                  <span className="absolute bottom-0 left-2 right-2 h-0.5 bg-[#F4F4F5]" />
                )}
              </button>
              <button
                onClick={() => setActiveTab("findings")}
                className={`relative flex h-full items-center gap-1.5 whitespace-nowrap px-2.5 text-[13px] font-medium transition-colors ${
                  activeTab === "findings"
                    ? "text-[#F4F4F5]"
                    : "text-[#9CA3AF] hover:text-[#F4F4F5]"
                }`}
              >
                Findings
                {findings.length > 0 && (
                  <span className="text-xs tabular-nums text-[#828A97]">{findings.length}</span>
                )}
                {activeTab === "findings" && (
                  <span className="absolute bottom-0 left-2 right-2 h-0.5 bg-[#F4F4F5]" />
                )}
              </button>
              <button
                onClick={() => setActiveTab("chokepoints")}
                className={`relative flex h-full items-center gap-1.5 whitespace-nowrap px-2.5 text-[13px] font-medium transition-colors ${
                  activeTab === "chokepoints"
                    ? "text-[#F4F4F5]"
                    : "text-[#9CA3AF] hover:text-[#F4F4F5]"
                }`}
              >
                Remediation Plan
                {revokedEdgeIds.length > 0 && (
                  <span className="rounded-full bg-[#30A46C]/20 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-[#30A46C]">
                    {revokedEdgeIds.length}
                  </span>
                )}
                {activeTab === "chokepoints" && (
                  <span className="absolute bottom-0 left-2 right-2 h-0.5 bg-[#F4F4F5]" />
                )}
              </button>
            </nav>
          </div>

          {/* Right: Snapshot Selector + Delete + Quiet Health Stat + Import / Export */}
          <div className="flex items-center gap-2">
            {snapshots.length > 0 && (
              <div className="hidden items-center gap-1 sm:flex">
                {confirmDelete ? (
                  <div className="flex items-center gap-1 whitespace-nowrap">
                    <button data-admin=""
                      onClick={handleDeleteCurrentSnapshot}
                      className="h-8 whitespace-nowrap rounded-[5px] bg-[#E5484D] px-2.5 text-xs font-medium text-white hover:bg-[#DC3B40]"
                    >
                      Delete
                    </button>
                    <button
                      onClick={() => setConfirmDelete(false)}
                      className="h-8 whitespace-nowrap rounded-[5px] border border-[#22242C] bg-[#18191E] px-2 text-xs text-[#9CA3AF] hover:text-[#F4F4F5]"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <>
                    <label htmlFor="snapshot-select" className="sr-only">
                      Active snapshot
                    </label>
                    <select
                      id="snapshot-select"
                      value={activeSnapshotId ?? ""}
                      onChange={(e) => {
                        setActiveSnapshotId(e.target.value);
                      }}
                      className="h-8 max-w-32 rounded-[5px] border border-[#22242C] bg-[#09090B] px-2 text-xs text-[#D4D4D8] hover:border-[#323540] lg:max-w-44 xl:max-w-56"
                    >
                      {snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.node_count}n · {s.edge_count}e)
                        </option>
                      ))}
                    </select>
                    <button data-admin=""
                      onClick={() => setConfirmDelete(true)}
                      aria-label="Delete active snapshot"
                      title="Delete active snapshot"
                      className="flex h-8 w-8 items-center justify-center rounded-[5px] border border-[#22242C] bg-[#18191E] text-[#9CA3AF] transition-colors hover:border-[#323540] hover:text-[#E5484D]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                    {snapshots.length >= 2 && (
                      <button
                        onClick={() => {
                          if (!compareTargetId || compareTargetId === compareBaseId) {
                            const tgt = activeSnapshotId ?? snapshots[0]?.id;
                            const base = snapshots.find((s) => s.id !== tgt)?.id ?? snapshots[0]?.id;
                            setCompareBaseId(base);
                            setCompareTargetId(tgt);
                          }
                          setActiveTab(activeTab === "compare" ? "explorer" : "compare");
                        }}
                        aria-label="Compare snapshots"
                        title="Compare snapshots side-by-side"
                        className={`flex h-8 items-center gap-1.5 rounded-[5px] border px-2 text-xs font-medium transition-colors ${
                          activeTab === "compare"
                            ? "border-[#323540] bg-[#202229] text-[#F4F4F5]"
                            : "border-[#22242C] bg-[#18191E] text-[#9CA3AF] hover:border-[#323540] hover:text-[#F4F4F5]"
                        }`}
                      >
                        <GitCompareArrows className="h-3.5 w-3.5" />
                        <span className="hidden xl:inline">Compare</span>
                      </button>
                    )}
                  </>
                )}
              </div>
            )}

            {subject && (
              <details className="relative">
                <summary aria-label="Account and sign out" title="Account and sign out"
                  className="flex h-8 w-8 cursor-pointer list-none items-center justify-center rounded-[5px] border border-[#22242C] bg-[#18191E] text-[#D4D4D8] hover:bg-[#202229]">
                  <UserRound className="h-4 w-4" />
                </summary>
                <div className="absolute right-0 top-9 z-50 w-48 rounded-md border border-[#323540] bg-[#111215] p-3 text-xs shadow-xl">
                  <p className="font-medium">{role === "admin" ? "Administrator" : "Reader"}</p>
                  <p className="mt-1 break-all text-[#9CA3AF]">{subject}</p>
                  <form action="/auth/logout" method="post">
                    <button type="submit" className="mt-3 w-full rounded border border-[#323540] p-2 hover:bg-[#202229]">
                      Sign out of ADCP
                    </button>
                  </form>
                </div>
              </details>
            )}
            {role === "reader" && <span className="text-xs text-[#E5A93C]">Read only</span>}
            {summary && (
              <div className="hidden items-center gap-1.5 px-2 text-xs tabular-nums text-[#9CA3AF] lg:flex">
                <span className={`h-2 w-2 rounded-full ${scoreDotColor}`} />
                <span>
                  Model <strong className="font-medium text-[#F4F4F5]">{effectiveScore ?? "Unscored"}</strong>
                </span>
              </div>
            )}

            <button data-admin=""
              onClick={() => setImportOpen(true)}
              className="flex h-8 items-center gap-1.5 rounded-[5px] bg-[#E4E4E7] px-3 text-xs font-medium text-[#09090B] transition-colors hover:bg-[#FFFFFF]"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Import</span>
            </button>

            {snapshots.length > 0 && (
              <div className="relative">
                <button
                  onClick={() => setExportMenuOpen((o) => !o)}
                  aria-label="Export snapshot"
                  aria-expanded={exportMenuOpen}
                  aria-haspopup="menu"
                  className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 text-xs font-medium text-[#D4D4D8] transition-colors hover:border-[#323540] hover:text-[#F4F4F5]"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">Export</span>
                </button>
                {exportMenuOpen && (
                  <div
                    role="menu"
                    onMouseLeave={() => setExportMenuOpen(false)}
                    className="absolute right-0 top-9 z-40 w-48 rounded-[6px] border border-[#323540] bg-[#111215] p-1 text-xs"
                  >
                    <a
                      role="menuitem"
                      href={`/api/export/csv${exportQs}`}
                      download
                      onClick={() => setExportMenuOpen(false)}
                      className="flex h-9 items-center rounded-[4px] px-2.5 text-[#D4D4D8] hover:bg-[#202229] hover:text-[#F4F4F5]"
                    >
                      Snapshot (.csv)
                    </a>
                    <a
                      role="menuitem"
                      href={`/api/export/json${exportQs}`}
                      download
                      onClick={() => setExportMenuOpen(false)}
                      className="flex h-9 items-center rounded-[4px] px-2.5 text-[#D4D4D8] hover:bg-[#202229] hover:text-[#F4F4F5]"
                    >
                      Snapshot JSON (.json)
                    </a>
                    <a
                      role="menuitem"
                      href={`/api/export/graphml${exportQs}`}
                      download
                      onClick={() => setExportMenuOpen(false)}
                      className="flex h-9 items-center rounded-[4px] px-2.5 text-[#D4D4D8] hover:bg-[#202229] hover:text-[#F4F4F5]"
                    >
                      GraphML (.graphml)
                    </a>
                    <a
                      role="menuitem"
                      href={`/api/export/report${exportQs}`}
                      download
                      onClick={() => setExportMenuOpen(false)}
                      className="flex h-9 items-center rounded-[4px] px-2.5 text-[#D4D4D8] hover:bg-[#202229] hover:text-[#F4F4F5]"
                    >
                      Audit Report (.md)
                    </a>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Mobile / Narrow Tablet Secondary Bar */}
        {snapshots.length > 0 && (
          <div
            className={`flex items-center justify-between gap-2 overflow-x-auto border-t border-[#22242C] px-3 py-1.5 ${
              activeTab === "explorer" ? "lg:hidden" : "md:hidden"
            }`}
          >
          <nav aria-label="Mobile sections" className="flex shrink-0 items-center gap-1 md:hidden">
            <button
              onClick={() => setActiveTab("explorer")}
              className={`min-h-9 rounded-[5px] px-2.5 py-1 text-xs font-medium ${
                activeTab === "explorer"
                  ? "bg-[#202229] text-[#F4F4F5]"
                  : "text-[#9CA3AF] hover:text-[#F4F4F5]"
              }`}
            >
              Graph
            </button>
            <button
              onClick={() => setActiveTab("findings")}
              className={`min-h-9 rounded-[5px] px-2.5 py-1 text-xs font-medium ${
                activeTab === "findings"
                  ? "bg-[#202229] text-[#F4F4F5]"
                  : "text-[#9CA3AF] hover:text-[#F4F4F5]"
              }`}
            >
              Findings ({findings.length})
            </button>
            <button
              onClick={() => setActiveTab("chokepoints")}
              className={`min-h-9 rounded-[5px] px-2.5 py-1 text-xs font-medium ${
                activeTab === "chokepoints"
                  ? "bg-[#202229] text-[#F4F4F5]"
                  : "text-[#9CA3AF] hover:text-[#F4F4F5]"
              }`}
            >
              Plan{revokedEdgeIds.length > 0 ? ` (${revokedEdgeIds.length})` : ""}
            </button>
            {snapshots.length >= 2 && (
              <button
                onClick={() => setActiveTab("compare")}
                className={`min-h-9 rounded-[5px] px-2.5 py-1 text-xs font-medium ${
                  activeTab === "compare"
                    ? "bg-[#202229] text-[#F4F4F5]"
                    : "text-[#9CA3AF] hover:text-[#F4F4F5]"
                }`}
              >
                Compare
              </button>
            )}
          </nav>

          {activeTab === "explorer" && (
            <div className="ml-auto flex shrink-0 items-center gap-1.5">
              <button
                onClick={() => {
                  setInspectorDrawerOpen(false);
                  setQueryDrawerOpen(true);
                }}
                className="flex min-h-9 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 text-xs font-medium text-[#D4D4D8]"
              >
                <SlidersHorizontal className="h-3.5 w-3.5" />
                Queries
              </button>
              <button
                onClick={() => {
                  setQueryDrawerOpen(false);
                  setInspectorDrawerOpen(true);
                }}
                className="flex min-h-9 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 text-xs font-medium text-[#D4D4D8]"
              >
                <GitBranch className="h-3.5 w-3.5" />
                Paths
              </button>
            </div>
          )}
        </div>
        )}
      </header>

      {/* Active Remediation Plan Strip */}
      {revokedEdgeIds.length > 0 && whatIfResult && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[#22242C] bg-[#18191E] px-4 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-medium text-[#F4F4F5]">
              Remediation plan: {revokedEdgeIds.length} staged
            </span>
            <span className="tabular-nums text-[#30A46C]">
              Tier-0 exposure {whatIfResult.before_exposed_principals} →{" "}
              {whatIfResult.after_exposed_principals} (-{whatIfResult.reduction_percent}%)
            </span>
            <span className="tabular-nums text-[#9CA3AF]">
              Model {whatIfResult.before_health_score ?? "N/A"} → {whatIfResult.after_health_score ?? "N/A"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button data-admin=""
              onClick={handleSaveHardenedSnapshot}
              disabled={savingSnapshot}
              className="flex h-8 items-center gap-1.5 rounded-[5px] bg-[#30A46C] px-2.5 font-medium text-[#FFFFFF] hover:bg-[#38B77A] disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              {savingSnapshot ? "Saving..." : "Save simulation"}
            </button>
            <button data-admin=""
              onClick={() => handleExportPlanFile("powershell")}
              className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#111215] px-2.5 font-medium text-[#D4D4D8] hover:bg-[#202229] hover:text-[#F4F4F5]"
            >
              <FileCode2 className="h-3.5 w-3.5" />
              Review .ps1
            </button>
            <button data-admin=""
              onClick={() => handleExportPlanFile("csv")}
              className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#111215] px-2.5 font-medium text-[#D4D4D8] hover:bg-[#202229] hover:text-[#F4F4F5]"
            >
              <Download className="h-3.5 w-3.5" />
              Snapshot CSV
            </button>
            <button
              onClick={() => setRevokedEdgeIds([])}
              className="flex h-8 items-center gap-1 rounded-[5px] px-2 text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Clear
            </button>
          </div>
        </div>
      )}

      {noticeMsg && (
        <div
          role="status"
          className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[#30A46C]/30 bg-[#122019] px-4 py-2 text-xs text-[#A7F3D0]"
        >
          <span>{noticeMsg}</span>
          <div className="flex items-center gap-3">
            {snapshots.length >= 2 && compareBaseId && compareTargetId && activeTab !== "compare" && (
              <button
                onClick={() => {
                  setActiveTab("compare");
                  setNoticeMsg(null);
                }}
                className="flex items-center gap-1 rounded-[4px] border border-[#30A46C]/40 bg-[#0E1D16] px-2 py-1 font-medium text-[#A7F3D0] hover:bg-[#163124]"
              >
                <GitCompareArrows className="h-3.5 w-3.5" />
                Compare before &amp; after
              </button>
            )}
            <button onClick={() => setNoticeMsg(null)} className="px-1 font-medium underline">
              Dismiss
            </button>
          </div>
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="flex shrink-0 items-center justify-between border-b border-[#E5484D]/35 bg-[#201215] px-4 py-2 text-xs text-[#FCA5A5]"
        >
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg(null)} className="px-2 font-medium underline">
            Dismiss
          </button>
        </div>
      )}

      {/* Main Workspace */}
      {snapshots.length === 0 ? (
        <main className="flex flex-1 flex-col items-center justify-center bg-[#09090B] px-6 text-center">
          <div className="max-w-md space-y-4 rounded-[8px] border border-[#22242C] bg-[#111215] p-6">
            <Shield className="mx-auto h-7 w-7 text-[#9CA3AF]" />
            <div>
              <h2 className="text-base font-semibold text-[#F4F4F5]">No snapshots loaded</h2>
              <p className="mt-1 text-[13px] leading-relaxed text-[#9CA3AF]">
                {role === "reader" ? "An administrator must load a snapshot first." :
                  "Import a directory snapshot to review modeled access and simulate changes."}
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <button data-admin=""
                onClick={() => setImportOpen(true)}
                className="flex h-9 items-center gap-1.5 rounded-[5px] bg-[#E4E4E7] px-4 text-xs font-medium text-[#09090B] hover:bg-[#FFFFFF]"
              >
                <Upload className="h-3.5 w-3.5" />
                Import directory data
              </button>
              <button data-admin=""
                onClick={handleCreateBlankGraph}
                className="flex h-9 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-3.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <Plus className="h-3.5 w-3.5" />
                New blank graph
              </button>
              <button data-admin=""
                onClick={handleLoadSample}
                className="flex h-9 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#111215] px-3.5 text-xs font-medium text-[#9CA3AF] hover:border-[#323540] hover:text-[#F4F4F5]"
              >
                <Database className="h-3.5 w-3.5" />
                Load demo
              </button>
            </div>
          </div>
        </main>
      ) : (
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        <div
          className={
            activeTab === "explorer"
              ? "flex min-h-0 min-w-0 flex-1 overflow-hidden"
              : "hidden"
          }
        >
          <aside className="hidden h-full w-[264px] shrink-0 border-r border-[#22242C] lg:block">
            {queryPanelContent}
          </aside>

          {queryDrawerOpen && (
            <div className="fixed inset-0 z-40 flex lg:hidden">
              <div className="h-full w-full max-w-xs border-r border-[#323540] bg-[#111215]">
                {queryPanelContent}
              </div>
              <button
                aria-label="Close query controls overlay"
                onClick={() => setQueryDrawerOpen(false)}
                className="flex-1 bg-black/65"
              />
            </div>
          )}

          <main className="relative min-w-0 flex-1">
            <GraphCanvas
              graphData={graphData}
              edgeCatalog={edgeCatalog}
              findings={findings}
              chokepoints={chokepoints}
              layout={layout}
              isVisible={activeTab === "explorer"}
              selectedNodeId={selectedNode?.id ?? null}
              selectedEdgeId={selectedEdge?.id ?? null}
              highlightedNodeIds={highlightedPath?.nodes ?? []}
              highlightedEdgeIds={highlightedPath?.edges ?? []}
              revokedEdgeIds={revokedEdgeIds}
              onSelectNode={(n) => {
                setSelectedNode(n);
                if (n) {
                  setActivePathIndex(null);
                  if (window.innerWidth < 1024) setInspectorDrawerOpen(true);
                }
              }}
              onSelectEdge={(e) => {
                setSelectedEdge(e);
                if (e) {
                  setActivePathIndex(null);
                  if (window.innerWidth < 1024) setInspectorDrawerOpen(true);
                }
              }}
              onSwitchToTier0Paths={() => runPreset("tier0")}
              onAddEntity={() => {
                setEditingNode(null);
                setEntityModalOpen(true);
              }}
              onAddRelation={() => {
                setEditingEdge(null);
                setEdgeDefaultSourceId(selectedNode?.id);
                setEdgeDefaultTargetId(undefined);
                setEdgeModalOpen(true);
              }}
              onConnectNodes={role !== "admin" ? undefined : (sourceId, targetId) => {
                setEditingEdge(null);
                setEdgeDefaultSourceId(sourceId);
                setEdgeDefaultTargetId(targetId);
                setEdgeModalOpen(true);
              }}
              onEditNode={(node) => {
                setEditingNode(node);
                setEntityModalOpen(true);
              }}
              onDeleteNode={handleDeleteNode}
              onEditEdge={(edge) => {
                setEditingEdge(edge);
                setEdgeDefaultSourceId(undefined);
                setEdgeDefaultTargetId(undefined);
                setEdgeModalOpen(true);
              }}
              onDeleteEdge={handleDeleteEdge}
              onToggleRevokeEdge={toggleRevokeEdge}
              onRunWhoControls={(nodeId) => {
                setActivePreset("custom");
                setQueryMode("who_controls");
                setTargetNodeId(nodeId);
                executeQuery({ mode: "who_controls", targetId: nodeId });
              }}
              onRunBlastRadius={(nodeId) => {
                setActivePreset("custom");
                setQueryMode("blast_radius");
                setSourceNodeId(nodeId);
                executeQuery({ mode: "blast_radius", sourceId: nodeId });
              }}
            />
          </main>

          <div className="hidden h-full lg:block">
            <InspectorPanel
              snapshotId={activeSnapshotId}
              selectedNode={selectedNode}
              selectedEdge={selectedEdge}
              allNodes={allNodes}
              edgeCatalog={edgeCatalog}
              paths={paths}
              activePathIndex={activePathIndex}
              revokedEdgeIds={revokedEdgeIds}
              onSelectPath={setActivePathIndex}
              onRunWhoControls={(nodeId) => {
                setActivePreset("custom");
                setQueryMode("who_controls");
                setTargetNodeId(nodeId);
                executeQuery({ mode: "who_controls", targetId: nodeId });
              }}
              onRunBlastRadius={(nodeId) => {
                setActivePreset("custom");
                setQueryMode("blast_radius");
                setSourceNodeId(nodeId);
                executeQuery({ mode: "blast_radius", sourceId: nodeId });
              }}
              onToggleRevokeEdge={toggleRevokeEdge}
              onEditNode={(node) => {
                setEditingNode(node);
                setEntityModalOpen(true);
              }}
              onDeleteNode={handleDeleteNode}
              onEditEdge={(edge) => {
                setEditingEdge(edge);
                setEdgeDefaultSourceId(undefined);
                setEdgeModalOpen(true);
              }}
              onDeleteEdge={handleDeleteEdge}
              onAddRelationFromNode={(nodeId) => {
                setEditingEdge(null);
                setEdgeDefaultSourceId(nodeId);
                setEdgeModalOpen(true);
              }}
              onClearSelection={() => {
                setSelectedNode(null);
                setSelectedEdge(null);
              }}
            />
          </div>

          {inspectorDrawerOpen && (
            <div className="fixed inset-0 z-40 flex justify-end lg:hidden">
              <button
                aria-label="Close inspector overlay"
                onClick={() => setInspectorDrawerOpen(false)}
                className="flex-1 bg-black/65"
              />
              <div className="h-full w-full max-w-sm border-l border-[#323540] bg-[#111215]">
                <InspectorPanel
                  snapshotId={activeSnapshotId}
                  selectedNode={selectedNode}
                  selectedEdge={selectedEdge}
                  allNodes={allNodes}
                  edgeCatalog={edgeCatalog}
                  paths={paths}
                  activePathIndex={activePathIndex}
                  revokedEdgeIds={revokedEdgeIds}
                  onSelectPath={(idx) => {
                    setActivePathIndex(idx);
                    setInspectorDrawerOpen(false);
                  }}
                  onRunWhoControls={(nodeId) => {
                    setActivePreset("custom");
                    setQueryMode("who_controls");
                    setTargetNodeId(nodeId);
                    setInspectorDrawerOpen(false);
                    executeQuery({ mode: "who_controls", targetId: nodeId });
                  }}
                  onRunBlastRadius={(nodeId) => {
                    setActivePreset("custom");
                    setQueryMode("blast_radius");
                    setSourceNodeId(nodeId);
                    setInspectorDrawerOpen(false);
                    executeQuery({ mode: "blast_radius", sourceId: nodeId });
                  }}
                  onToggleRevokeEdge={toggleRevokeEdge}
                  onEditNode={(node) => {
                    setEditingNode(node);
                    setEntityModalOpen(true);
                  }}
                  onDeleteNode={handleDeleteNode}
                  onEditEdge={(edge) => {
                    setEditingEdge(edge);
                    setEdgeDefaultSourceId(undefined);
                    setEdgeModalOpen(true);
                  }}
                  onDeleteEdge={handleDeleteEdge}
                  onAddRelationFromNode={(nodeId) => {
                    setEditingEdge(null);
                    setEdgeDefaultSourceId(nodeId);
                    setEdgeModalOpen(true);
                  }}
                  onClearSelection={() => {
                    setSelectedNode(null);
                    setSelectedEdge(null);
                  }}
                  onCloseDrawer={() => setInspectorDrawerOpen(false)}
                />
              </div>
            </div>
          )}
        </div>

        {activeTab === "findings" && (
          <div className="flex-1 overflow-hidden">
            <FindingsView
              summary={summary}
              findings={findings}
              revokedEdgeIds={revokedEdgeIds}
              onSimulateEdges={(edgeIds) => {
                addRevokedEdges(edgeIds);
              }}
              onInspectNode={(nodeId) => {
                const node = allNodes.find((n) => n.id === nodeId) ?? null;
                setActiveTab("explorer");
                setActivePreset("custom");
                setSelectedNode(node);
                setQueryMode("blast_radius");
                setSourceNodeId(nodeId);
                executeQuery({ mode: "blast_radius", sourceId: nodeId });
              }}
            />
          </div>
        )}

        {activeTab === "chokepoints" && (
          <div className="flex-1 overflow-hidden">
            <ChokepointsView
              chokepoints={chokepoints}
              stagedEdgeIds={revokedEdgeIds}
              planPreview={whatIfResult}
              savingSnapshot={savingSnapshot}
              onToggleEdge={toggleRevokeEdge}
              onStageTopN={addRevokedEdges}
              onClearPlan={() => setRevokedEdgeIds([])}
              onSaveHardenedSnapshot={handleSaveHardenedSnapshot}
              onExportPlanFile={handleExportPlanFile}
            />
          </div>
        )}

        {activeTab === "compare" && (
          <div className="flex-1 overflow-hidden">
            <CompareView
              snapshots={snapshots}
              initialBaseId={compareBaseId}
              initialTargetId={compareTargetId}
              onBackToGraph={() => setActiveTab("explorer")}
            />
          </div>
        )}
      </div>
      )}

      {/* One-Click Undo Toast for Graph Edits */}
      {undoEntry && (
        <div
          role="status"
          className="fixed bottom-5 left-1/2 z-50 flex -translate-x-1/2 items-center gap-3 rounded-[6px] border border-[#323540] bg-[#111215] px-3.5 py-2 text-xs text-[#F4F4F5]"
        >
          <span className="max-w-xs truncate sm:max-w-md">{undoEntry.label}</span>
          <button
            type="button"
            disabled={undoBusy}
            onClick={handleUndoDelete}
            className="flex h-7 items-center gap-1 rounded-[4px] bg-[#E4E4E7] px-2.5 text-xs font-medium text-[#09090B] hover:bg-[#FFFFFF] disabled:opacity-50"
          >
            <Undo2 className="h-3.5 w-3.5" />
            {undoBusy ? "Restoring..." : "Undo"}
          </button>
          <button
            type="button"
            onClick={() => setUndoEntry(null)}
            aria-label="Dismiss undo notice"
            className="flex h-7 w-7 items-center justify-center rounded-[4px] text-[#828A97] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <ImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={async (snap) => {
          const snaps = await api.listSnapshots();
          setSnapshots(snaps);
          if (activeId.current === activeSnapshotId) setActiveSnapshotId(snap.id);
        }}
      />

      <EntityModal
        open={entityModalOpen}
        snapshotId={activeSnapshotId}
        initialNode={editingNode}
        domains={domains}
        onClose={() => {
          setEntityModalOpen(false);
          setEditingNode(null);
        }}
        onSaved={async (node, isNew) => {
          if (activeId.current !== activeSnapshotId) return;
          setSelectedNode(node);
          setSelectedEdge(null);
          await refreshAfterGraphEdit(isNew);
        }}
      />

      <EdgeModal
        open={edgeModalOpen}
        snapshotId={activeSnapshotId}
        nodes={sortedNodes}
        edgeCatalog={edgeCatalog}
        initialEdge={editingEdge}
        defaultSourceId={edgeDefaultSourceId}
        defaultTargetId={edgeDefaultTargetId}
        onClose={() => {
          setEdgeModalOpen(false);
          setEditingEdge(null);
          setEdgeDefaultSourceId(undefined);
          setEdgeDefaultTargetId(undefined);
        }}
        onSaved={async (edge) => {
          if (activeId.current !== activeSnapshotId) return;
          setSelectedEdge(edge);
          setSelectedNode(null);
          await refreshAfterGraphEdit(false);
        }}
      />
    </div>
  );
}
