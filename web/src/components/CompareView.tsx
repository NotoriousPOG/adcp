import { useEffect, useState } from "react";
import { ArrowLeftRight, ArrowRight, CheckCircle2, MinusCircle, PlusCircle } from "lucide-react";
import { api } from "../api";
import type { DiffEdgeItem, SnapshotDiff, SnapshotMeta } from "../types";

interface CompareViewProps {
  snapshots: SnapshotMeta[];
  initialBaseId?: string;
  initialTargetId?: string;
  onBackToGraph: () => void;
}

const SEV_COLOR: Record<string, string> = {
  critical: "text-[#FCA5A5]",
  high: "text-[#FDBA74]",
  medium: "text-[#E5A93C]",
  low: "text-[#93C5FD]",
  info: "text-[#9CA3AF]",
};

function tierColor(tier: number): string {
  if (tier === 0) return "text-[#E5A93C]";
  if (tier === 1) return "text-[#60A5FA]";
  return "text-[#D4D4D8]";
}

function formatDelta(val: number, suffix = "", invertGood = false): { text: string; cls: string } {
  if (val === 0) return { text: `0${suffix}`, cls: "text-[#828A97]" };
  const sign = val > 0 ? "+" : "";
  const isGood = invertGood ? val < 0 : val > 0;
  return {
    text: `${sign}${val}${suffix}`,
    cls: isGood ? "text-[#30A46C]" : "text-[#E5484D]",
  };
}

function EdgeDiffList({
  title,
  emptyText,
  items,
  kind,
}: {
  title: string;
  emptyText: string;
  items: DiffEdgeItem[];
  kind: "removed" | "added";
}) {
  const Icon = kind === "removed" ? MinusCircle : PlusCircle;
  const iconCls = kind === "removed" ? "text-[#30A46C]" : "text-[#E5484D]";

  return (
    <div className="rounded-[8px] border border-[#22242C] bg-[#111215]">
      <div className="flex items-center justify-between border-b border-[#22242C] px-4 py-3">
        <div className="flex items-center gap-2">
          <Icon className={`h-4 w-4 ${iconCls}`} />
          <h3 className="text-sm font-semibold text-[#F4F4F5]">
            {title} ({items.length})
          </h3>
        </div>
      </div>

      {items.length === 0 ? (
        <div className="px-4 py-6 text-xs text-[#828A97]">{emptyText}</div>
      ) : (
        <div className="divide-y divide-[#22242C]">
          {items.map((edge) => (
            <div
              key={`${kind}-${edge.id}-${edge.source_name}-${edge.target_name}-${edge.edge_type}`}
              className="flex flex-col justify-between gap-2 px-4 py-3 sm:flex-row sm:items-center"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5 text-[13px] font-medium text-[#F4F4F5]">
                  <span title={edge.source_id}>{edge.source_name}</span>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#828A97]" />
                  <span title={edge.target_id} className={tierColor(edge.target_tier)}>{edge.target_name}</span>
                </div>
                <div className="mt-0.5 text-xs text-[#828A97]">
                  T{edge.source_tier} {edge.source_type} to T{edge.target_tier} {edge.target_type}
                  {edge.is_inherited ? " · Inherited" : ""}
                </div>
              </div>
              <span
                className={`shrink-0 font-mono text-xs ${
                  SEV_COLOR[edge.severity] ?? SEV_COLOR.info
                }`}
              >
                {edge.edge_type}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function CompareView({
  snapshots,
  initialBaseId,
  initialTargetId,
  onBackToGraph,
}: CompareViewProps) {
  const defaultTarget = initialTargetId ?? snapshots[0]?.id ?? "";
  const defaultBase =
    initialBaseId ?? snapshots.find((s) => s.id !== defaultTarget)?.id ?? snapshots[0]?.id ?? "";

  const [baseId, setBaseId] = useState(defaultBase);
  const [targetId, setTargetId] = useState(defaultTarget);
  const [diff, setDiff] = useState<SnapshotDiff | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialBaseId) setBaseId(initialBaseId);
    if (initialTargetId) setTargetId(initialTargetId);
  }, [initialBaseId, initialTargetId]);

  useEffect(() => {
    if (!baseId || !targetId) return;
    let cancelled = false;
    setDiff(null);
    setLoading(true);
    setError(null);
    api
      .compareSnapshots(baseId, targetId)
      .then((res) => {
        if (!cancelled) setDiff(res);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [baseId, targetId]);

  if (snapshots.length < 2) {
    return (
      <div className="flex h-full flex-col items-center justify-center bg-[#09090B] px-6 text-center">
        <h2 className="text-base font-semibold text-[#F4F4F5]">Compare Snapshots</h2>
        <p className="mt-1.5 max-w-md text-[13px] text-[#9CA3AF]">
          Import a second directory snapshot or save a hardened snapshot from the Remediation Plan
          to compare before and after exposure.
        </p>
        <button
          onClick={onBackToGraph}
          className="mt-4 h-9 rounded-[5px] border border-[#323540] bg-[#18191E] px-3.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
        >
          Return to Graph
        </button>
      </div>
    );
  }

  const scoreDelta = diff?.deltas.health_score == null
    ? { text: "Unscored", cls: "text-[#9CA3AF]" }
    : formatDelta(diff.deltas.health_score);
  const exposureDelta = diff ? formatDelta(diff.deltas.exposure_percent, "%", true) : null;
  const principalsDelta = diff ? formatDelta(diff.deltas.exposed_principals, "", true) : null;

  return (
    <div className="h-full overflow-y-auto bg-[#09090B] px-4 py-6 sm:px-6">
      <div className="mx-auto max-w-[1160px] space-y-5">
        <div className="flex flex-col justify-between gap-3 md:flex-row md:items-end">
          <div>
            <h2 className="text-base font-semibold text-[#F4F4F5]">Snapshot Comparison</h2>
            <p className="mt-1 text-[13px] text-[#9CA3AF]">
              Side-by-side posture delta, removed or added control relations, and resolved audit
              findings.
            </p>
          </div>
          <button
            onClick={onBackToGraph}
            className="h-8 self-start rounded-[5px] border border-[#22242C] bg-[#18191E] px-3 text-xs font-medium text-[#D4D4D8] hover:border-[#323540] hover:text-[#F4F4F5] md:self-auto"
          >
            Back to Graph
          </button>
        </div>

        {/* Baseline vs Target Selector Bar */}
        <div className="grid grid-cols-1 items-end gap-3 rounded-[8px] border border-[#22242C] bg-[#111215] p-4 md:grid-cols-[1fr_auto_1fr]">
          <div>
            <label htmlFor="compare-base" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
              Baseline (Before)
            </label>
            <select
              id="compare-base"
              value={baseId}
              onChange={(e) => setBaseId(e.target.value)}
              className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
            >
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.node_count}n · {s.edge_count}e)
                </option>
              ))}
            </select>
          </div>

          <button
            type="button"
            onClick={() => {
              setBaseId(targetId);
              setTargetId(baseId);
            }}
            aria-label="Swap baseline and target snapshots"
            title="Swap baseline and target"
            className="flex h-9 w-9 items-center justify-center self-center rounded-[5px] border border-[#22242C] bg-[#18191E] text-[#9CA3AF] hover:border-[#323540] hover:text-[#F4F4F5] md:self-end"
          >
            <ArrowLeftRight className="h-4 w-4" />
          </button>

          <div>
            <label
              htmlFor="compare-target"
              className="mb-1 block text-xs font-medium text-[#9CA3AF]"
            >
              Target (After)
            </label>
            <select
              id="compare-target"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
            >
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.node_count}n · {s.edge_count}e)
                </option>
              ))}
            </select>
          </div>
        </div>

        {error && (
          <div className="rounded-[6px] border border-[#E5484D]/40 bg-[#E5484D]/10 px-4 py-3 text-xs text-[#FCA5A5]">
            {error}
          </div>
        )}

        {loading && !diff && (
          <div className="rounded-[8px] border border-[#22242C] bg-[#111215] px-4 py-10 text-center text-xs text-[#9CA3AF]">
            Computing snapshot diff...
          </div>
        )}

        {diff && scoreDelta && exposureDelta && principalsDelta && (
          <>
            {/* Delta Metric Strip */}
            <div className="grid grid-cols-2 divide-y divide-[#22242C] rounded-[8px] border border-[#22242C] bg-[#111215] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Model score</div>
                <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                  <span className="whitespace-nowrap text-lg font-semibold text-[#F4F4F5] xl:text-xl">
                    {diff.base.health_score ?? "N/A"} → {diff.target.health_score ?? "N/A"}
                  </span>
                  <span className={`text-xs font-medium ${scoreDelta.cls}`}>{scoreDelta.text}</span>
                </div>
                <div className="mt-0.5 text-xs text-[#828A97]">
                  Grade {diff.base.grade ?? "N/A"} to {diff.target.grade ?? "N/A"}
                </div>
              </div>

              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Tier-0 exposure</div>
                <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                  <span className="whitespace-nowrap text-lg font-semibold text-[#F4F4F5] xl:text-xl">
                    {diff.base.exposure_percent}% → {diff.target.exposure_percent}%
                  </span>
                  <span className={`text-xs font-medium ${exposureDelta.cls}`}>
                    {exposureDelta.text}
                  </span>
                </div>
                <div className="mt-0.5 text-xs tabular-nums text-[#828A97]">
                  {diff.base.non_tier0_controlling_tier0} →{" "}
                  {diff.target.non_tier0_controlling_tier0} principals ({principalsDelta.text})
                </div>
              </div>

              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Control edges</div>
                <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                  <span className="whitespace-nowrap text-lg font-semibold text-[#F4F4F5] xl:text-xl">
                    {diff.base.total_edges} → {diff.target.total_edges}
                  </span>
                </div>
                <div className="mt-0.5 text-xs tabular-nums text-[#828A97]">
                  {diff.removed_edges.length} removed · {diff.added_edges.length} added
                </div>
              </div>

              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Findings change</div>
                <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                  <span className="text-xl font-semibold text-[#30A46C]">
                    {diff.resolved_findings.length}
                  </span>
                  <span className="text-xs text-[#828A97]">reduced/resolved</span>
                </div>
                <div className="mt-0.5 text-xs tabular-nums text-[#828A97]">
                  {diff.new_findings.length} new/increased
                </div>
              </div>
            </div>

            {/* Resolved / New Findings */}
            {(diff.resolved_findings.length > 0 || diff.new_findings.length > 0) && (
              <div className="rounded-[8px] border border-[#22242C] bg-[#111215]">
                <div className="border-b border-[#22242C] px-4 py-3">
                  <h3 className="text-sm font-semibold text-[#F4F4F5]">Finding Changes</h3>
                </div>
                <div className="divide-y divide-[#22242C]">
                  {diff.resolved_findings.map((f) => (
                    <div
                      key={`res-${f.rule_id}`}
                      className="flex flex-col justify-between gap-2 px-4 py-3 sm:flex-row sm:items-center"
                    >
                      <div className="flex items-center gap-2.5 text-[13px]">
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-[#30A46C]" />
                        <span className="font-mono text-xs text-[#828A97]">{f.rule_id}</span>
                        <span className="font-medium text-[#F4F4F5]">{f.title}</span>
                      </div>
                      <span className="shrink-0 text-xs font-medium tabular-nums text-[#30A46C]">
                        {f.before_count} → {f.after_count}{" "}
                        {f.after_count === 0 ? "(Resolved)" : "instances"}
                      </span>
                    </div>
                  ))}
                  {diff.new_findings.map((f) => (
                    <div
                      key={`new-${f.rule_id}`}
                      className="flex flex-col justify-between gap-2 px-4 py-3 sm:flex-row sm:items-center"
                    >
                      <div className="flex items-center gap-2.5 text-[13px]">
                        <PlusCircle className="h-4 w-4 shrink-0 text-[#E5484D]" />
                        <span className="font-mono text-xs text-[#828A97]">{f.rule_id}</span>
                        <span className="font-medium text-[#F4F4F5]">{f.title}</span>
                      </div>
                      <span className="shrink-0 text-xs font-medium tabular-nums text-[#E5484D]">
                        {f.before_count} → {f.after_count} instances
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Removed vs Added Control Edges */}
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <EdgeDiffList
                title="Removed Control Relations"
                emptyText="No control relations were removed between these snapshots."
                items={diff.removed_edges}
                kind="removed"
              />
              <EdgeDiffList
                title="Added Control Relations"
                emptyText="No new control relations were introduced between these snapshots."
                items={diff.added_edges}
                kind="added"
              />
            </div>

            {/* Entity Changes (only shown if entities were added or removed) */}
            {(diff.added_nodes.length > 0 || diff.removed_nodes.length > 0) && (
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                <div className="rounded-[8px] border border-[#22242C] bg-[#111215]">
                  <div className="border-b border-[#22242C] px-4 py-3">
                    <h3 className="text-sm font-semibold text-[#F4F4F5]">
                      Removed Entities ({diff.removed_nodes.length})
                    </h3>
                  </div>
                  {diff.removed_nodes.length === 0 ? (
                    <div className="px-4 py-5 text-xs text-[#828A97]">None</div>
                  ) : (
                    <div className="divide-y divide-[#22242C]">
                      {diff.removed_nodes.map((n) => (
                        <div
                          key={`rem-n-${n.id}`}
                          className="flex items-center justify-between px-4 py-2.5 text-xs"
                        >
                          <span className="font-medium text-[#F4F4F5]">{n.name}</span>
                          <span className="text-[#828A97]">
                            T{n.tier} · {n.node_type}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-[8px] border border-[#22242C] bg-[#111215]">
                  <div className="border-b border-[#22242C] px-4 py-3">
                    <h3 className="text-sm font-semibold text-[#F4F4F5]">
                      Added Entities ({diff.added_nodes.length})
                    </h3>
                  </div>
                  {diff.added_nodes.length === 0 ? (
                    <div className="px-4 py-5 text-xs text-[#828A97]">None</div>
                  ) : (
                    <div className="divide-y divide-[#22242C]">
                      {diff.added_nodes.map((n) => (
                        <div
                          key={`add-n-${n.id}`}
                          className="flex items-center justify-between px-4 py-2.5 text-xs"
                        >
                          <span className="font-medium text-[#F4F4F5]">{n.name}</span>
                          <span className="text-[#828A97]">
                            T{n.tier} · {n.node_type}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
