import type {
  ADEdge,
  ADNode,
  AuditFinding,
  Chokepoint,
  ControlGraphData,
  ControlPath,
  EdgeCategory,
  EdgeMetadata,
  GraphSummary,
  NodeDetailsResponse,
  NodeOption,
  SnapshotDiff,
  SnapshotMeta,
  WhatIfResult,
} from "./types";

async function request(url: string, init?: RequestInit) {
  const response = await fetch(url, init);
  if (response.status === 401 && response.headers.get("X-ADCP-Login") === "oidc") {
    window.location.replace("/");
    throw new Error("Your session expired. Sign in again.");
  }
  return response;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await request(url, init);
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = body.detail;
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  session: () => fetchJson<{ role: "admin" | "reader"; mode?: "oidc"; subject?: string }>("/api/session"),
  getEdgeCatalog: () => fetchJson<Record<string, EdgeMetadata>>("/api/catalog/edges"),

  listSnapshots: () => fetchJson<SnapshotMeta[]>("/api/snapshots"),

  compareSnapshots: (baseId: string, targetId: string) =>
    fetchJson<SnapshotDiff>(
      `/api/snapshots/compare?base_id=${encodeURIComponent(baseId)}&target_id=${encodeURIComponent(targetId)}`
    ),

  loadSampleSnapshot: () =>
    fetchJson<SnapshotMeta>("/api/snapshots/load-sample", { method: "POST" }),

  createBlankSnapshot: (name: string, domain: string) =>
    fetchJson<SnapshotMeta>("/api/snapshots/create", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, domain }),
    }),

  createNode: (payload: {
    id?: string;
    snapshot_id?: string;
    name: string;
    node_type: string;
    domain?: string;
    tier: number;
    high_value: boolean;
    enabled: boolean;
    distinguished_name: string;
    sid: string | null;
    ou?: string | null;
    description: string;
    properties?: Record<string, unknown>;
  }) =>
    fetchJson<ADNode>("/api/graph/nodes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateNode: (
    nodeId: string,
    payload: {
      snapshot_id?: string;
      name: string;
      node_type: string;
      tier: number;
      high_value: boolean;
      enabled: boolean;
      distinguished_name: string;
      sid: string | null;
      description: string;
    }
  ) =>
    fetchJson<ADNode>(`/api/graph/node/${encodeURIComponent(nodeId)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  deleteNode: (nodeId: string, snapshotId?: string) => {
    const qs = snapshotId ? `?snapshot_id=${encodeURIComponent(snapshotId)}` : "";
    return fetchJson<{ deleted: boolean; node: ADNode; edges: ADEdge[] }>(
      `/api/graph/node/${encodeURIComponent(nodeId)}${qs}`,
      { method: "DELETE" }
    );
  },

  restoreNode: (snapshotId: string, node: ADNode, edges: ADEdge[]) =>
    fetchJson<{ restored: boolean }>("/api/graph/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ snapshot_id: snapshotId, node, edges }),
    }),

  createEdge: (payload: {
    id?: string;
    snapshot_id?: string;
    source: string;
    target: string;
    edge_type: string;
    is_inherited: boolean;
    properties: Record<string, unknown>;
  }) =>
    fetchJson<import("./types").ADEdge>("/api/graph/edges", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updateEdge: (
    edgeId: string,
    payload: {
      snapshot_id?: string;
      source: string;
      target: string;
      edge_type: string;
      is_inherited: boolean;
      properties: Record<string, unknown>;
    }
  ) =>
    fetchJson<import("./types").ADEdge>(`/api/graph/edge/${encodeURIComponent(edgeId)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  deleteEdge: (edgeId: string, snapshotId?: string) => {
    const qs = snapshotId ? `?snapshot_id=${encodeURIComponent(snapshotId)}` : "";
    return fetchJson<{ deleted: boolean }>(
      `/api/graph/edge/${encodeURIComponent(edgeId)}${qs}`,
      { method: "DELETE" }
    );
  },

  importSnapshots: async (files: File[], name: string, fmt: string) => {
    const form = new FormData();
    for (const file of files) {
      form.append("files", file);
    }
    form.append("name", name);
    form.append("fmt", fmt);
    return fetchJson<SnapshotMeta>("/api/snapshots/import", {
      method: "POST",
      body: form,
    });
  },

  deleteSnapshot: (snapshotId: string) =>
    fetchJson<{ deleted: boolean }>(`/api/snapshots/${encodeURIComponent(snapshotId)}`, {
      method: "DELETE",
    }),

  getSummary: (snapshotId?: string) => {
    const qs = snapshotId ? `?snapshot_id=${encodeURIComponent(snapshotId)}` : "";
    return fetchJson<GraphSummary>(`/api/graph/summary${qs}`);
  },

  getFullGraph: (snapshotId?: string, maxNodes = 250) => {
    const params = new URLSearchParams();
    if (snapshotId) params.set("snapshot_id", snapshotId);
    params.set("max_nodes", String(maxNodes));
    return fetchJson<ControlGraphData>(`/api/graph/full?${params.toString()}`);
  },

  listNodes: async (snapshotId: string, signal?: AbortSignal) => {
    const limit = 1000;
    const nodes: NodeOption[] = [];
    for (;;) {
      const params = new URLSearchParams({
        snapshot_id: snapshotId,
        limit: String(limit),
        offset: String(nodes.length),
        compact: "true",
      });
      const page = await fetchJson<NodeOption[]>(`/api/graph/nodes?${params}`, { signal });
      nodes.push(...page);
      if (page.length < limit) return nodes;
    }
  },

  getNodeDetails: (nodeId: string, snapshotId?: string) => {
    const qs = snapshotId ? `?snapshot_id=${encodeURIComponent(snapshotId)}` : "";
    return fetchJson<NodeDetailsResponse>(
      `/api/graph/node/${encodeURIComponent(nodeId)}${qs}`
    );
  },

  whoControls: (params: {
    target_id: string;
    max_depth: number;
    exclude_tier0_sources: boolean;
    excluded_edge_ids: string[];
    categories?: EdgeCategory[];
    snapshot_id?: string;
  }) =>
    fetchJson<ControlGraphData>("/api/analysis/who-controls", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params),
    }),

  blastRadius: (params: {
    source_id: string;
    max_depth: number;
    excluded_edge_ids: string[];
    categories?: EdgeCategory[];
    snapshot_id?: string;
  }) =>
    fetchJson<ControlGraphData>("/api/analysis/blast-radius", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params),
    }),

  shortestPaths: (params: {
    source_id?: string | null;
    target_id?: string | null;
    to_tier0: boolean;
    max_depth: number;
    limit: number;
    excluded_edge_ids: string[];
    categories?: EdgeCategory[];
    snapshot_id?: string;
  }) =>
    fetchJson<{ paths: ControlPath[]; graph: ControlGraphData }>(
      "/api/analysis/shortest-paths",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(params),
      }
    ),

  getFindings: (snapshotId?: string, excludedEdgeIds: string[] = []) => {
    const params = new URLSearchParams();
    if (snapshotId) params.set("snapshot_id", snapshotId);
    for (const id of excludedEdgeIds) params.append("excluded_edge_id", id);
    const qs = params.toString() ? `?${params.toString()}` : "";
    return fetchJson<AuditFinding[]>(`/api/analysis/findings${qs}`);
  },

  getChokepoints: (snapshotId?: string, excludedEdgeIds: string[] = []) => {
    const params = new URLSearchParams();
    if (snapshotId) params.set("snapshot_id", snapshotId);
    for (const id of excludedEdgeIds) params.append("excluded_edge_id", id);
    const qs = params.toString() ? `?${params.toString()}` : "";
    return fetchJson<Chokepoint[]>(`/api/analysis/chokepoints${qs}`);
  },

  previewRemediation: (edgeIds: string[], snapshotId?: string) =>
    fetchJson<WhatIfResult>("/api/remediation/preview", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        edge_ids_to_remove: edgeIds,
        snapshot_id: snapshotId,
      }),
    }),

  applyRemediation: (edgeIds: string[], newSnapshotName: string, snapshotId?: string) =>
    fetchJson<SnapshotMeta>("/api/remediation/apply", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        edge_ids_to_remove: edgeIds,
        new_snapshot_name: newSnapshotName,
        snapshot_id: snapshotId,
      }),
    }),

  downloadRemediationFile: async (
    kind: "powershell" | "runbook" | "csv" | "json",
    edgeIds: string[],
    snapshotId?: string,
    domain = "ad"
  ) => {
    const res = await request(`/api/remediation/export/${kind}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        edge_ids_to_remove: edgeIds,
        snapshot_id: snapshotId,
      }),
    });
    if (!res.ok) {
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore
      }
      throw new Error(detail);
    }
    const blob = await res.blob();
    const extMap = {
      powershell: "review-only.ps1",
      runbook: "change-runbook.md",
      csv: "hardened.csv",
      json: "hardened.json",
    };
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${domain.toLowerCase()}-${extMap[kind]}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
