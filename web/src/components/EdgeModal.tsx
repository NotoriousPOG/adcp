import { useEffect, useMemo, useState } from "react";
import { NodeSelect } from "./NodeSelect";
import { X } from "lucide-react";
import { api } from "../api";
import type { ADEdge, NodeOption, EdgeMetadata } from "../types";

interface EdgeModalProps {
  open: boolean;
  snapshotId?: string;
  nodes: NodeOption[];
  edgeCatalog: Record<string, EdgeMetadata>;
  initialEdge: ADEdge | null;
  defaultSourceId?: string;
  defaultTargetId?: string;
  onClose: () => void;
  onSaved: (edge: ADEdge, isNew: boolean) => void;
}

const SEV_DOT: Record<string, string> = {
  critical: "bg-[#E5484D]",
  high: "bg-[#E5943C]",
  medium: "bg-[#E5A93C]",
  low: "bg-[#60A5FA]",
  info: "bg-[#6B7280]",
};

export function EdgeModal({
  open,
  snapshotId,
  nodes,
  edgeCatalog,
  initialEdge,
  defaultSourceId,
  defaultTargetId,
  onClose,
  onSaved,
}: EdgeModalProps) {
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [edgeType, setEdgeType] = useState("MEMBER_OF");
  const [isInherited, setIsInherited] = useState(false);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const edgeTypes = useMemo(() => Object.keys(edgeCatalog).sort(), [edgeCatalog]);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (initialEdge) {
      setSource(initialEdge.source);
      setTarget(initialEdge.target);
      setEdgeType(initialEdge.edge_type);
      setIsInherited(initialEdge.is_inherited);
      setNote(String(initialEdge.properties?.note ?? ""));
    } else {
      const firstSrc = defaultSourceId || nodes[0]?.id || "";
      const firstTgt =
        (defaultTargetId && defaultTargetId !== firstSrc ? defaultTargetId : "") ||
        nodes.find((n) => n.id !== firstSrc && n.tier === 0)?.id ||
        nodes.find((n) => n.id !== firstSrc)?.id ||
        "";
      setSource(firstSrc);
      setTarget(firstTgt);
      setEdgeType("MEMBER_OF");
      setIsInherited(false);
      setNote("");
    }
  }, [open, initialEdge, defaultSourceId, defaultTargetId, nodes]);

  if (!open) return null;

  const isEdit = Boolean(initialEdge);
  const meta = edgeCatalog[edgeType];
  const srcNode = nodes.find((n) => n.id === source);
  const tgtNode = nodes.find((n) => n.id === target);
  const crossesTierUp = Boolean(srcNode && tgtNode && srcNode.tier > tgtNode.tier);
  const isCompromising = Boolean(
    meta &&
      !meta.is_structural &&
      (meta.severity === "critical" || meta.severity === "high" || crossesTierUp)
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!source || !target) {
      setError("Select both a source and a target entity.");
      return;
    }
    if (source === target) {
      setError("Source and target must be different entities.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const properties: Record<string, unknown> = {
        ...(initialEdge?.properties ?? {}),
      };
      if (note.trim()) {
        properties.note = note.trim();
      } else {
        delete properties.note;
      }

      const payload = {
        snapshot_id: snapshotId,
        source,
        target,
        edge_type: edgeType,
        is_inherited: isInherited,
        properties,
      };
      const saved = initialEdge
        ? await api.updateEdge(initialEdge.id, payload)
        : await api.createEdge(payload);
      onSaved(saved, !isEdit);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="edge-modal-title"
      data-ui
    >
      <form
        onSubmit={handleSubmit}
        className="flex max-h-[90dvh] w-full max-w-md flex-col rounded-[8px] border border-[#323540] bg-[#111215]"
      >
        <div className="flex items-center justify-between border-b border-[#22242C] px-5 py-3.5">
          <h2 id="edge-modal-title" className="text-sm font-semibold text-[#F4F4F5]">
            {isEdit ? "Edit Control Relationship" : "New Control Relationship"}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close relationship dialog"
            className="flex h-8 w-8 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-3.5 overflow-y-auto p-5 text-[13px]">
          {nodes.length < 2 ? (
            <p className="text-xs text-[#9CA3AF]">
              Create at least two entities first before adding a control relationship.
            </p>
          ) : (
            <>
              <div>
                <label htmlFor="edge-source" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
                  Source entity
                </label>
                <NodeSelect id="edge-source" label="source entity" nodes={nodes}
                  value={source} onChange={setSource} />
              </div>

              <div>
                <label htmlFor="edge-type" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
                  Relationship type
                </label>
                <select
                  id="edge-type"
                  value={edgeType}
                  onChange={(e) => setEdgeType(e.target.value)}
                  className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 font-mono text-xs text-[#F4F4F5] hover:border-[#323540]"
                >
                  {edgeTypes.map((et) => (
                    <option key={et} value={et}>
                      {et} ({edgeCatalog[et]?.category})
                    </option>
                  ))}
                </select>
                {meta && (
                  <div
                    className={`mt-2 rounded-[5px] border px-3 py-2 text-xs ${
                      isCompromising
                        ? "border-[#E5484D]/40 bg-[#E5484D]/8 text-[#D4D4D8]"
                        : "border-[#22242C] bg-[#09090B] text-[#9CA3AF]"
                    }`}
                  >
                    <div className="mb-0.5 flex items-center gap-1.5 font-medium capitalize text-[#D4D4D8]">
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          SEV_DOT[meta.severity] ?? SEV_DOT.info
                        }`}
                      />
                      {meta.severity} · {meta.category}
                      {crossesTierUp && srcNode && tgtNode && (
                        <span className="ml-auto font-mono text-[11px] font-normal text-[#E5484D]">
                          T{srcNode.tier} → T{tgtNode.tier} escalation
                        </span>
                      )}
                    </div>
                    <p className="leading-relaxed">{meta.description}</p>
                    {isCompromising && meta.remediation && (
                      <p className="mt-1.5 border-t border-[#E5484D]/25 pt-1.5 text-[11px] text-[#E4E4E7]">
                        <span className="font-medium text-[#E5484D]">Risk impact:</span> Flags an audit finding and dashed correction overlay. Fix: {meta.remediation}
                      </p>
                    )}
                  </div>
                )}
              </div>

              <div>
                <label htmlFor="edge-target" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
                  Target entity
                </label>
                <NodeSelect id="edge-target" label="target entity" nodes={nodes}
                  value={target} onChange={setTarget} />
              </div>

              <label className="flex items-center gap-2 text-xs text-[#D4D4D8]">
                <input
                  type="checkbox"
                  checked={isInherited}
                  onChange={(e) => setIsInherited(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-[#323540] bg-[#09090B] accent-[#E4E4E7]"
                />
                Inherited ACE (dashed edge)
              </label>

              <div>
                <label htmlFor="edge-note" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
                  Note / Evidence (optional)
                </label>
                <input
                  id="edge-note"
                  type="text"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="e.g. Ticket #4821 temporary delegation"
                  className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] placeholder-[#828A97] hover:border-[#323540]"
                />
              </div>
            </>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-[5px] border border-[#E5484D]/40 bg-[#201215] px-3 py-2 text-xs text-[#FCA5A5]"
            >
              {error}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[#22242C] px-5 py-3">
          <button
            type="button"
            onClick={onClose}
            className="h-8 rounded-[5px] px-3 text-xs font-medium text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || nodes.length < 2 || !source || !target}
            className="h-8 rounded-[5px] bg-[#E4E4E7] px-3.5 text-xs font-medium text-[#09090B] hover:bg-[#FFFFFF] disabled:opacity-40"
          >
            {busy ? "Saving..." : isEdit ? "Save changes" : "Add relationship"}
          </button>
        </div>
      </form>
    </div>
  );
}
