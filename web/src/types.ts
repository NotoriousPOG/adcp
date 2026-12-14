export type NodeType =
  | "Domain"
  | "User"
  | "Group"
  | "Computer"
  | "OU"
  | "GPO"
  | "Container"
  | "CertTemplate"
  | "Mailbox";

export type EdgeCategory =
  | "Group"
  | "ACL"
  | "GPO"
  | "Delegation"
  | "LocalAdmin"
  | "ADCS"
  | "Exchange"
  | "Hierarchy";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface ADNode {
  id: string;
  name: string;
  node_type: NodeType;
  domain: string;
  distinguished_name: string;
  sid: string | null;
  tier: number;
  high_value: boolean;
  enabled: boolean;
  ou: string | null;
  description: string;
  properties: Record<string, unknown>;
}

export type NodeOption = Pick<ADNode, "id" | "name" | "node_type" | "domain" | "tier" | "high_value">;

export interface ADEdge {
  id: string;
  source: string;
  target: string;
  edge_type: string;
  is_inherited: boolean;
  properties: Record<string, unknown>;
}

export interface EdgeMetadata {
  edge_type: string;
  category: EdgeCategory;
  severity: Severity;
  is_structural: boolean;
  description: string;
  remediation: string;
  reference?: string;
}

export interface SnapshotMeta {
  id: string;
  name: string;
  domain: string;
  source_format: string;
  created_at: string;
  node_count: number;
  edge_count: number;
  description: string;
}

export interface ControlGraphData {
  nodes: ADNode[];
  edges: ADEdge[];
  meta: Record<string, unknown>;
}

export interface ControlPath {
  nodes: string[];
  edges: string[];
  length: number;
  source_name: string;
  target_name: string;
  max_severity: Severity;
  edge_types: string[];
}

export interface AuditFinding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  category: string;
  description: string;
  remediation: string;
  reference?: string;
  affected_nodes: string[];
  affected_edges: string[];
  count: number;
}

export interface Chokepoint {
  edge_id: string;
  source_id: string;
  source_name: string;
  source_type: NodeType;
  source_tier: number;
  target_id: string;
  target_name: string;
  target_type: NodeType;
  target_tier: number;
  edge_type: string;
  severity: Severity;
  paths_broken: number;
  principals_disconnected: number;
  impact_percent: number;
  remediation: string;
}

export interface GraphSummary {
  snapshot: SnapshotMeta;
  health_score: number | null;
  grade: string | null;
  coverage: {
    status: "partial" | "insufficient";
    evidence: string[];
    skipped_rules: string[];
    unresolved_references: number;
    limitations: string[];
  };
  total_nodes: number;
  total_edges: number;
  nodes_by_type: Record<string, number>;
  nodes_by_tier: Record<string, number>;
  edges_by_category: Record<string, number>;
  tier0_count: number;
  non_tier0_controlling_tier0: number;
  total_non_tier0_principals: number;
  exposure_percent: number;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
}

export interface WhatIfResult {
  removed_edge_ids: string[];
  before_exposed_principals: number;
  after_exposed_principals: number;
  principals_remediated: number;
  reduction_percent: number;
  before_health_score: number | null;
  after_health_score: number | null;
  remaining_paths_sample: ControlPath[];
}

export interface NodeDetailsResponse {
  node: ADNode;
  incoming: Array<{ edge: ADEdge; metadata: EdgeMetadata; source: ADNode }>;
  outgoing: Array<{ edge: ADEdge; metadata: EdgeMetadata; target: ADNode }>;
  stats: {
    direct_in: number;
    direct_out: number;
    total_controllers: number;
    non_tier0_controllers: number;
    blast_radius_count: number;
    tier0_reachable_count: number;
  };
}

export interface DiffEdgeItem {
  id: string;
  source_id: string;
  source_name: string;
  source_type: NodeType;
  source_tier: number;
  target_id: string;
  target_name: string;
  target_type: NodeType;
  target_tier: number;
  edge_type: string;
  severity: Severity;
  category: EdgeCategory;
  is_inherited: boolean;
  is_structural: boolean;
}

export interface DiffFindingItem {
  rule_id: string;
  title: string;
  severity: Severity;
  before_count: number;
  after_count: number;
}

export interface SnapshotDiff {
  base: GraphSummary;
  target: GraphSummary;
  deltas: {
    health_score: number | null;
    exposure_percent: number;
    exposed_principals: number;
    total_nodes: number;
    total_edges: number;
    critical_findings: number;
    high_findings: number;
  };
  added_nodes: ADNode[];
  removed_nodes: ADNode[];
  added_edges: DiffEdgeItem[];
  removed_edges: DiffEdgeItem[];
  resolved_findings: DiffFindingItem[];
  new_findings: DiffFindingItem[];
}
