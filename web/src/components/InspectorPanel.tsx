import { useEffect, useMemo, useState } from "react";
import {
  ArrowRight,
  Crosshair,
  Link2,
  Pencil,
  Plus,
  Radio,
  Trash2,
  Undo2,
  X,
} from "lucide-react";
import { api } from "../api";
import type {
  ADEdge,
  ADNode,
  ControlPath,
  EdgeMetadata,
  NodeDetailsResponse,
  NodeOption,
} from "../types";

interface InspectorPanelProps {
  snapshotId?: string;
  selectedNode: NodeOption | null;
  selectedEdge: ADEdge | null;
  allNodes: NodeOption[];
  edgeCatalog: Record<string, EdgeMetadata>;
  paths: ControlPath[];
  activePathIndex: number | null;
  revokedEdgeIds: string[];
  onSelectPath: (index: number | null) => void;
  onRunWhoControls: (nodeId: string) => void;
  onRunBlastRadius: (nodeId: string) => void;
  onToggleRevokeEdge: (edgeId: string) => void;
  onEditNode: (node: ADNode) => void;
  onDeleteNode: (nodeId: string) => void;
  onEditEdge: (edge: ADEdge) => void;
  onDeleteEdge: (edgeId: string) => void;
  onAddRelationFromNode: (nodeId: string) => void;
  onClearSelection: () => void;
  onCloseDrawer?: () => void;
}

const SEV_DOT: Record<string, string> = {
  critical: "bg-[#E5484D]",
  high: "bg-[#E5943C]",
  medium: "bg-[#E5A93C]",
  low: "bg-[#60A5FA]",
  info: "bg-[#6B7280]",
};

export function InspectorPanel({
  snapshotId,
  selectedNode,
  selectedEdge,
  allNodes,
  edgeCatalog,
  paths,
  activePathIndex,
  revokedEdgeIds,
  onSelectPath,
  onRunWhoControls,
  onRunBlastRadius,
  onToggleRevokeEdge,
  onEditNode,
  onDeleteNode,
  onEditEdge,
  onDeleteEdge,
  onAddRelationFromNode,
  onClearSelection,
  onCloseDrawer,
}: InspectorPanelProps) {
  const [nodeDetails, setNodeDetails] = useState<NodeDetailsResponse | null>(null);
  const [failedNode, setFailedNode] = useState<NodeOption | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const nodeById = useMemo(() => new Map(allNodes.map((n) => [n.id, n])), [allNodes]);

  useEffect(() => {
    setConfirmDelete(false);
  }, [selectedNode?.id, selectedEdge?.id]);

  useEffect(() => {
    if (!selectedNode) {
      setNodeDetails(null);
      return;
    }
    let cancelled = false;
    setNodeDetails(null);
    setFailedNode(null);
    api
      .getNodeDetails(selectedNode.id, snapshotId)
      .then((res) => {
        if (!cancelled) setNodeDetails(res);
      })
      .catch(() => {
        if (!cancelled) setFailedNode(selectedNode);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedNode, snapshotId]);

  const handleClose = () => {
    if (selectedNode || selectedEdge) {
      onClearSelection();
    } else if (onCloseDrawer) {
      onCloseDrawer();
    }
  };

  if (selectedEdge) {
    const meta = edgeCatalog[selectedEdge.edge_type];
    const srcNode = nodeById.get(selectedEdge.source);
    const tgtNode = nodeById.get(selectedEdge.target);
    const isRevoked = revokedEdgeIds.includes(selectedEdge.id);

    return (
      <aside className="flex h-full w-full flex-col bg-[#111215] lg:w-[320px] lg:shrink-0 lg:border-l lg:border-[#22242C]">
        <div className="flex items-center justify-between border-b border-[#22242C] px-4 py-2.5">
          <h2 className="text-sm font-semibold text-[#F4F4F5]">Control Relation</h2>
          <button
            onClick={handleClose}
            aria-label="Close relation inspector"
            className="flex h-8 w-8 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-4 text-[13px]">
          <div className="space-y-2 border-b border-[#22242C] pb-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-medium text-[#F4F4F5]">
                {selectedEdge.edge_type}
              </span>
              {meta && (
                <span className="flex items-center gap-1.5 text-xs capitalize text-[#9CA3AF]">
                  <span
                    className={`h-2 w-2 rounded-full ${SEV_DOT[meta.severity] ?? SEV_DOT.info}`}
                  />
                  {meta.severity}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5 text-sm font-medium text-[#F4F4F5]">
              <span className="truncate">{srcNode?.name ?? selectedEdge.source}</span>
              <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#828A97]" />
              <span className="truncate text-[#E5A93C]">
                {tgtNode?.name ?? selectedEdge.target}
              </span>
            </div>
            <div className="text-xs text-[#828A97]">
              {meta?.category ?? "Relation"} · {selectedEdge.is_inherited ? "Inherited ACE" : "Explicit ACE"}
            </div>
          </div>

          {meta && (
            <>
              <div>
                <h3 className="mb-1 text-xs font-semibold text-[#9CA3AF]">Reported relationship (effective access unverified)</h3>
                <p className="leading-relaxed text-[#D4D4D8]">{meta.description}</p>
              </div>

              <div>
                <h3 className="mb-1 text-xs font-semibold text-[#9CA3AF]">Review guidance</h3>
                <p className="leading-relaxed text-[#D4D4D8]">{meta.remediation}</p>
                {meta.reference && (
                  <p className="mt-1.5 text-xs text-[#828A97]">Basis: {meta.reference}</p>
                )}
              </div>
            </>
          )}

          {Object.keys(selectedEdge.properties).length > 0 && (
            <div className="border-t border-[#22242C] pt-3">
              <h3 className="mb-1.5 text-xs font-semibold text-[#9CA3AF]">Evidence</h3>
              <dl className="space-y-1 font-mono text-xs">
                {Object.entries(selectedEdge.properties).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-2">
                    <dt className="text-[#828A97]">{k}</dt>
                    <dd className="text-right text-[#D4D4D8]">{String(v)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}

          <div className="space-y-2 pt-2">
            <button
              onClick={() => onToggleRevokeEdge(selectedEdge.id)}
              className={`flex min-h-9 w-full items-center justify-center gap-1.5 rounded-[5px] px-3 py-2 text-xs font-medium transition-colors ${
                isRevoked
                  ? "border border-[#323540] bg-[#18191E] text-[#F4F4F5] hover:bg-[#202229]"
                  : "bg-[#E4E4E7] text-[#09090B] hover:bg-[#FFFFFF]"
              }`}
            >
              {isRevoked ? (
                <>
                  <Undo2 className="h-3.5 w-3.5" />
                  Remove from Remediation Plan
                </>
              ) : (
                <>
                  <Plus className="h-3.5 w-3.5" />
                  Add Removal to Remediation Plan
                </>
              )}
            </button>

            <div data-admin="" className="grid grid-cols-2 gap-1.5">
              <button
                onClick={() => onEditEdge(selectedEdge)}
                className="flex min-h-9 items-center justify-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 py-1.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <Pencil className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Edit
              </button>
              {confirmDelete ? (
                <button
                  onClick={() => onDeleteEdge(selectedEdge.id)}
                  className="flex min-h-9 items-center justify-center gap-1.5 rounded-[5px] bg-[#E5484D] px-2.5 py-1.5 text-xs font-medium text-white hover:bg-[#DC3B40]"
                >
                  Confirm delete
                </button>
              ) : (
                <button
                  onClick={() => setConfirmDelete(true)}
                  className="flex min-h-9 items-center justify-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 py-1.5 text-xs font-medium text-[#9CA3AF] hover:border-[#323540] hover:text-[#E5484D]"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete
                </button>
              )}
            </div>
          </div>
        </div>
      </aside>
    );
  }

  if (selectedNode) {
    const details = nodeDetails?.node.id === selectedNode.id ? nodeDetails.node : null;
    return (
      <aside className="flex h-full w-full flex-col bg-[#111215] lg:w-[320px] lg:shrink-0 lg:border-l lg:border-[#22242C]">
        <div className="flex items-center justify-between border-b border-[#22242C] px-4 py-2.5">
          <div className="min-w-0">
            <h2 className="truncate text-sm font-semibold text-[#F4F4F5]">{selectedNode.name}</h2>
            <p className="text-xs text-[#828A97]">
              {selectedNode.node_type} · Tier {selectedNode.tier}
              {selectedNode.high_value ? " · High value" : ""}
            </p>
          </div>
          <button
            onClick={handleClose}
            aria-label="Close node inspector"
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-4 text-[13px]">
          <div className="space-y-1.5">
            <div className="grid grid-cols-2 gap-1.5">
              <button
                onClick={() => onRunWhoControls(selectedNode.id)}
                className="flex min-h-9 items-center justify-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 py-1.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <Crosshair className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Controllers
              </button>
              <button
                onClick={() => onRunBlastRadius(selectedNode.id)}
                className="flex min-h-9 items-center justify-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 py-1.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <Radio className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Blast Radius
              </button>
            </div>
            <div data-admin="" className="grid grid-cols-3 gap-1.5">
              <button
                disabled={!details}
                onClick={() => details && onEditNode(details)}
                className="flex min-h-8 items-center justify-center gap-1 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2 text-xs font-medium text-[#D4D4D8] hover:border-[#323540] hover:text-[#F4F4F5]"
              >
                <Pencil className="h-3 w-3" />
                Edit
              </button>
              <button
                onClick={() => onAddRelationFromNode(selectedNode.id)}
                className="flex min-h-8 items-center justify-center gap-1 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2 text-xs font-medium text-[#D4D4D8] hover:border-[#323540] hover:text-[#F4F4F5]"
              >
                <Link2 className="h-3 w-3" />
                Link
              </button>
              {confirmDelete ? (
                <button
                  onClick={() => onDeleteNode(selectedNode.id)}
                  className="flex min-h-8 items-center justify-center rounded-[5px] bg-[#E5484D] px-2 text-xs font-medium text-white hover:bg-[#DC3B40]"
                >
                  Confirm
                </button>
              ) : (
                <button
                  onClick={() => setConfirmDelete(true)}
                  className="flex min-h-8 items-center justify-center gap-1 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2 text-xs font-medium text-[#9CA3AF] hover:border-[#323540] hover:text-[#E5484D]"
                >
                  <Trash2 className="h-3 w-3" />
                  Delete
                </button>
              )}
            </div>
          </div>

          {failedNode === selectedNode ? (
            <p role="alert">Could not load entity details.</p>
          ) : !details || !nodeDetails ? (
            <div className="py-4 text-center text-xs text-[#828A97]">Loading details...</div>
          ) : (
            <>
              <p className="text-xs text-[#9CA3AF]">
                Tier source: {String(details.properties.tier_source ?? "Supplied")}
                {details.node_type === "Group" && (" · " + (
                  details.properties.security_enabled === true ? "Security group" :
                  details.properties.security_enabled === false ? "Distribution group" : "Group type unverified"
                ))}
              </p>
              {details.description && (
                <p className="leading-relaxed text-[#9CA3AF]">{details.description}</p>
              )}
              <div className="grid grid-cols-2 divide-x divide-[#22242C] rounded-[6px] border border-[#22242C] bg-[#09090B]">
                <div className="px-3 py-2.5">
                  <div className="text-[11px] text-[#9CA3AF]">Non-T0 controllers</div>
                  <div className="mt-0.5 text-lg font-semibold tabular-nums text-[#E5943C]">
                    {nodeDetails.stats.non_tier0_controllers}
                  </div>
                </div>
                <div className="px-3 py-2.5">
                  <div className="text-[11px] text-[#9CA3AF]">Reachable objects</div>
                  <div className="mt-0.5 text-lg font-semibold tabular-nums text-[#F4F4F5]">
                    {nodeDetails.stats.blast_radius_count}
                  </div>
                </div>
              </div>

              <div className="space-y-1.5 border-t border-[#22242C] pt-3">
                <h3 className="text-xs font-semibold text-[#9CA3AF]">Attributes</h3>
                {details.sid && (
                  <div className="break-all font-mono text-[11px] text-[#D4D4D8]">
                    <span className="text-[#828A97]">SID </span>
                    {details.sid}
                  </div>
                )}
                {details.distinguished_name && (
                  <div className="break-all font-mono text-[11px] text-[#D4D4D8]">
                    <span className="text-[#828A97]">DN </span>
                    {details.distinguished_name}
                  </div>
                )}
                {Object.entries(details.properties).map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-2 font-mono text-[11px]">
                    <span className="text-[#828A97]">{k}</span>
                    <span className="text-[#D4D4D8]">{String(v)}</span>
                  </div>
                ))}
              </div>

              <div className="border-t border-[#22242C] pt-3">
                <h3 className="mb-1.5 text-xs font-semibold text-[#9CA3AF]">
                  Direct incoming ({nodeDetails.incoming.length})
                </h3>
                {nodeDetails.incoming.length === 0 ? (
                  <div className="text-xs text-[#828A97]">None</div>
                ) : (
                  <ul className="divide-y divide-[#22242C] text-xs">
                    {nodeDetails.incoming.map((item) => (
                      <li
                        key={item.edge.id}
                        className="flex items-center justify-between gap-2 py-1.5"
                      >
                        <span className="truncate text-[#F4F4F5]">{item.source.name}</span>
                        <span className="shrink-0 font-mono text-[11px] text-[#E5943C]">
                          {item.edge.edge_type}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="border-t border-[#22242C] pt-3">
                <h3 className="mb-1.5 text-xs font-semibold text-[#9CA3AF]">
                  Direct outgoing ({nodeDetails.outgoing.length})
                </h3>
                {nodeDetails.outgoing.length === 0 ? (
                  <div className="text-xs text-[#828A97]">None</div>
                ) : (
                  <ul className="divide-y divide-[#22242C] text-xs">
                    {nodeDetails.outgoing.map((item) => (
                      <li
                        key={item.edge.id}
                        className="flex items-center justify-between gap-2 py-1.5"
                      >
                        <span className="shrink-0 font-mono text-[11px] text-[#9CA3AF]">
                          {item.edge.edge_type}
                        </span>
                        <span className="truncate text-[#F4F4F5]">{item.target.name}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </>
          )}
        </div>
      </aside>
    );
  }

  return (
    <aside className="flex h-full w-full flex-col bg-[#111215] lg:w-[320px] lg:shrink-0 lg:border-l lg:border-[#22242C]">
      <div className="flex items-center justify-between border-b border-[#22242C] px-4 py-2.5">
        <h2 className="text-sm font-semibold text-[#F4F4F5]">
          Control Paths{" "}
          {paths.length > 0 && (
            <span className="font-normal tabular-nums text-[#828A97]">({paths.length})</span>
          )}
        </h2>
        <div className="flex items-center gap-1">
          {activePathIndex !== null && (
            <button
              onClick={() => onSelectPath(null)}
              className="rounded px-2 py-1 text-xs text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
            >
              Clear
            </button>
          )}
          {onCloseDrawer && (
            <button
              onClick={onCloseDrawer}
              aria-label="Close paths drawer"
              className="flex h-8 w-8 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5] lg:hidden"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto text-[13px]">
        {paths.length === 0 ? (
          <div className="px-4 py-10 text-center">
            <p className="font-medium text-[#D4D4D8]">Select a node or edge</p>
            <p className="mt-1 text-xs leading-relaxed text-[#828A97]">
              Click any edge to inspect its control mechanism and add it to your Remediation Plan,
              or click a node to pivot incoming controllers and blast radius.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-[#22242C]">
            {paths.map((p, idx) => {
              const active = activePathIndex === idx;
              return (
                <button
                  key={`${p.source_name}-${p.target_name}-${idx}`}
                  onClick={() => onSelectPath(active ? null : idx)}
                  className={`w-full px-4 py-3 text-left transition-colors ${
                    active ? "bg-[#18191E]" : "hover:bg-[#18191E]/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex min-w-0 items-center gap-1.5 font-medium text-[#F4F4F5]">
                      <span
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                          SEV_DOT[p.max_severity] ?? SEV_DOT.info
                        }`}
                      />
                      <span className="truncate">
                        {p.source_name} → {p.target_name}
                      </span>
                    </span>
                    <span className="shrink-0 text-xs tabular-nums text-[#828A97]">
                      {p.length}h
                    </span>
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-[#9CA3AF]">
                    {p.edge_types.join(" -> ")}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </aside>
  );
}
