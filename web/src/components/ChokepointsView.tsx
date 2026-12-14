import {
  ArrowRight,
  CheckSquare,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  RotateCcw,
  Save,
  Square,
} from "lucide-react";
import type { Chokepoint, WhatIfResult } from "../types";

interface ChokepointsViewProps {
  chokepoints: Chokepoint[];
  stagedEdgeIds: string[];
  planPreview: WhatIfResult | null;
  savingSnapshot: boolean;
  onToggleEdge: (edgeId: string) => void;
  onStageTopN: (edgeIds: string[]) => void;
  onClearPlan: () => void;
  onSaveHardenedSnapshot: () => void;
  onExportPlanFile: (kind: "powershell" | "runbook" | "csv" | "json") => void;
}

const REL_SEVERITY_COLOR: Record<string, string> = {
  critical: "text-[#FCA5A5]",
  high: "text-[#FDBA74]",
  medium: "text-[#E5A93C]",
  low: "text-[#93C5FD]",
  info: "text-[#9CA3AF]",
};

function tierTextColor(tier: number): string {
  if (tier === 0) return "text-[#E5A93C]";
  if (tier === 1) return "text-[#60A5FA]";
  return "text-[#D4D4D8]";
}

export function ChokepointsView({
  chokepoints,
  stagedEdgeIds,
  planPreview,
  savingSnapshot,
  onToggleEdge,
  onStageTopN,
  onClearPlan,
  onSaveHardenedSnapshot,
  onExportPlanFile,
}: ChokepointsViewProps) {
  return (
    <div className="h-full overflow-y-auto bg-[#09090B] px-4 py-6 sm:px-6">
      <div className="mx-auto max-w-[1160px] space-y-5">
        <div className="flex flex-col justify-between gap-3 md:flex-row md:items-end">
          <div>
            <h2 className="text-base font-semibold text-[#F4F4F5]">Remediation Plan</h2>
            <p className="mt-1 max-w-2xl text-[13px] text-[#9CA3AF]">
              Simulate changes to this snapshot. Counts reflect modeled relationships only.
              Exports require administrator review and cannot change a live directory.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {chokepoints.length > 0 && (
              <button
                onClick={() => onStageTopN(chokepoints.slice(0, 3).map((c) => c.edge_id))}
                className="h-8 rounded-[5px] bg-[#E4E4E7] px-3 text-xs font-medium text-[#09090B] transition-colors hover:bg-[#FFFFFF]"
              >
                Stage top 3 priorities
              </button>
            )}
            {stagedEdgeIds.length > 0 && (
              <button
                onClick={onClearPlan}
                className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 text-xs font-medium text-[#9CA3AF] hover:border-[#323540] hover:text-[#F4F4F5]"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Clear ({stagedEdgeIds.length})
              </button>
            )}
          </div>
        </div>

        {/* Staged Plan Summary & Implementation Exports */}
        {planPreview && stagedEdgeIds.length > 0 && (
          <div className="rounded-[8px] border border-[#323540] bg-[#111215]">
            <div className="grid grid-cols-1 divide-y divide-[#22242C] sm:grid-cols-3 sm:divide-x sm:divide-y-0">
              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Staged changes</div>
                <div className="mt-1 text-xl font-semibold tabular-nums text-[#F4F4F5]">
                  {planPreview.removed_edge_ids.length} control edge(s)
                </div>
              </div>
              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Projected Tier-0 exposure</div>
                <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                  <span className="text-xl font-semibold text-[#30A46C]">
                    {planPreview.before_exposed_principals} → {planPreview.after_exposed_principals}
                  </span>
                  <span className="text-xs text-[#30A46C]">-{planPreview.reduction_percent}%</span>
                </div>
              </div>
              <div className="px-4 py-3.5">
                <div className="text-xs text-[#9CA3AF]">Projected model score</div>
                <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                  <span className="text-xl font-semibold text-[#F4F4F5]">
                    {planPreview.before_health_score ?? "N/A"} → {planPreview.after_health_score ?? "N/A"}
                  </span>

                </div>
              </div>
            </div>

            <div data-admin="" className="flex flex-wrap items-center gap-2 border-t border-[#22242C] px-4 py-3">
              <button
                onClick={onSaveHardenedSnapshot}
                disabled={savingSnapshot}
                className="flex h-8 items-center gap-1.5 rounded-[5px] bg-[#30A46C] px-3 text-xs font-medium text-[#FFFFFF] transition-colors hover:bg-[#38B77A] disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {savingSnapshot ? "Saving..." : "Save simulated snapshot"}
              </button>

              <button
                onClick={() => onExportPlanFile("powershell")}
                className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <FileCode2 className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Review only (.ps1)
              </button>

              <button
                onClick={() => onExportPlanFile("runbook")}
                className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <FileText className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Runbook (.md)
              </button>

              <button
                onClick={() => onExportPlanFile("csv")}
                className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Snapshot CSV
              </button>

              <button
                onClick={() => onExportPlanFile("json")}
                className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#323540] bg-[#18191E] px-2.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                <Download className="h-3.5 w-3.5 text-[#9CA3AF]" />
                Edited JSON
              </button>
            </div>
          </div>
        )}

        {/* Mobile stacked list */}
        <div className="divide-y divide-[#22242C] rounded-[8px] border border-[#22242C] bg-[#111215] md:hidden">
          {chokepoints.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#9CA3AF]">
              No candidate changes were found. Check evidence coverage in Findings.
            </div>
          ) : (
            chokepoints.map((cp) => {
              const selected = stagedEdgeIds.includes(cp.edge_id);
              return (
                <button
                  key={cp.edge_id}
                  onClick={() => onToggleEdge(cp.edge_id)}
                  className={`w-full px-4 py-3.5 text-left transition-colors ${
                    selected ? "bg-[#18191E]" : "hover:bg-[#18191E]/50"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {selected ? (
                        <CheckSquare className="h-4 w-4 text-[#F4F4F5]" />
                      ) : (
                        <Square className="h-4 w-4 text-[#828A97]" />
                      )}
                      <span
                        className={`font-mono text-xs ${
                          REL_SEVERITY_COLOR[cp.severity] ?? REL_SEVERITY_COLOR.info
                        }`}
                      >
                        {cp.edge_type}
                      </span>
                    </div>
                    <span
                      className={`text-xs font-medium tabular-nums ${
                        cp.principals_disconnected > 0 ? "text-[#30A46C]" : "text-[#828A97]"
                      }`}
                    >
                      -{cp.impact_percent}% ({cp.principals_disconnected})
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[13px] font-medium text-[#F4F4F5]">
                    <span>{cp.source_name}</span>
                    <ArrowRight className="h-3.5 w-3.5 text-[#828A97]" />
                    <span className={tierTextColor(cp.target_tier)}>{cp.target_name}</span>
                  </div>
                  <p className="mt-1 text-xs text-[#9CA3AF]">{cp.remediation}</p>
                </button>
              );
            })
          )}
        </div>

        {/* Desktop Table */}
        <div className="hidden overflow-x-auto rounded-[8px] border border-[#22242C] bg-[#111215] md:block">
          <table className="w-full text-left text-[13px]">
            <thead className="border-b border-[#22242C] text-xs font-medium text-[#9CA3AF]">
              <tr>
                <th className="w-12 px-4 py-2.5">Stage</th>
                <th className="px-4 py-2.5">Control edge</th>
                <th className="px-4 py-2.5">Relation</th>
                <th className="px-4 py-2.5">Exposure reduced</th>
                <th className="px-4 py-2.5">Paths</th>
                <th className="px-4 py-2.5">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#22242C]">
              {chokepoints.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-xs text-[#9CA3AF]">
                    No candidate changes were found. Check evidence coverage in Findings.
                  </td>
                </tr>
              ) : (
                chokepoints.map((cp) => {
                  const selected = stagedEdgeIds.includes(cp.edge_id);
                  return (
                    <tr
                      key={cp.edge_id}
                      onClick={() => onToggleEdge(cp.edge_id)}
                      className={`cursor-pointer transition-colors ${
                        selected ? "bg-[#18191E]" : "hover:bg-[#18191E]/60"
                      }`}
                    >
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleEdge(cp.edge_id);
                          }}
                          aria-label={`Stage fix for ${cp.source_name} to ${cp.target_name}`}
                          aria-pressed={selected}
                          className="flex h-8 w-8 items-center justify-center rounded"
                        >
                          {selected ? (
                            <CheckSquare className="h-4 w-4 text-[#F4F4F5]" />
                          ) : (
                            <Square className="h-4 w-4 text-[#828A97]" />
                          )}
                        </button>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1.5 font-medium text-[#F4F4F5]">
                          <span>{cp.source_name}</span>
                          <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#828A97]" />
                          <span className={tierTextColor(cp.target_tier)}>{cp.target_name}</span>
                        </div>
                        <div className="mt-0.5 text-xs text-[#828A97]">
                          T{cp.source_tier} {cp.source_type} to T{cp.target_tier} {cp.target_type}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`font-mono text-xs ${
                            REL_SEVERITY_COLOR[cp.severity] ?? REL_SEVERITY_COLOR.info
                          }`}
                        >
                          {cp.edge_type}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2 tabular-nums">
                          <span
                            className={`font-medium ${
                              cp.principals_disconnected > 0 ? "text-[#30A46C]" : "text-[#828A97]"
                            }`}
                          >
                            {cp.principals_disconnected}
                          </span>
                          <div className="h-1.5 w-16 overflow-hidden rounded-full bg-[#22242C]">
                            <div
                              className="h-full rounded-full bg-[#30A46C]"
                              style={{ width: `${Math.min(100, cp.impact_percent)}%` }}
                            />
                          </div>
                          <span className="text-xs text-[#9CA3AF]">{cp.impact_percent}%</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 tabular-nums text-[#D4D4D8]">{cp.paths_broken}</td>
                      <td className="max-w-xs px-4 py-3 text-xs leading-relaxed text-[#9CA3AF]">
                        {cp.remediation}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
