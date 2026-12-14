import { Info, Eye, Plus } from "lucide-react";
import type { AuditFinding, GraphSummary } from "../types";

interface FindingsViewProps {
  summary: GraphSummary | null;
  findings: AuditFinding[];
  revokedEdgeIds: string[];
  onSimulateEdges: (edgeIds: string[]) => void;
  onInspectNode: (nodeId: string) => void;
}

const SEV_DOT: Record<string, string> = {
  critical: "bg-[#E5484D]",
  high: "bg-[#E5943C]",
  medium: "bg-[#E5A93C]",
  low: "bg-[#60A5FA]",
  info: "bg-[#6B7280]",
};

const SEV_TEXT: Record<string, string> = {
  critical: "text-[#FCA5A5]",
  high: "text-[#FDBA74]",
  medium: "text-[#F3C969]",
  low: "text-[#93C5FD]",
  info: "text-[#9CA3AF]",
};

export function FindingsView({
  summary,
  findings,
  revokedEdgeIds,
  onSimulateEdges,
  onInspectNode,
}: FindingsViewProps) {
  return (
    <div className="h-full overflow-y-auto bg-[#09090B] px-4 py-6 sm:px-6">
      <div className="mx-auto max-w-[1160px] space-y-6">
        {summary && (
          <section className="space-y-2 border-b border-[#323540] pb-4 text-xs leading-5 text-[#9CA3AF]">
            <h2 className="text-sm font-semibold text-[#F4F4F5]">
              {summary.coverage.status === "insufficient" ? "Insufficient data" : "Partial evidence"}
            </h2>
            <p>Observed categories: {summary.coverage.evidence.join(", ") || "None"}</p>
            <p>Unresolved references: {summary.coverage.unresolved_references}
              {" · "}Rules without evidence: {summary.coverage.skipped_rules.join(", ") || "None"}</p>
            <ul className="list-disc pl-4">
              {summary.coverage.limitations.map((item) => <li key={item}>{item}</li>)}
            </ul>
          </section>
        )}
        {summary && (
          <div className="grid grid-cols-2 divide-y divide-[#22242C] rounded-[8px] border border-[#22242C] bg-[#111215] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
            <div className="px-4 py-3.5">
              <div className="text-xs text-[#9CA3AF]">Baseline model score</div>
              <div className="mt-1 flex items-baseline gap-1.5 tabular-nums">
                <span className="text-2xl font-semibold text-[#F4F4F5]">
                  {summary.health_score ?? "N/A"}
                </span>
                {summary.grade && <span className="text-xs text-[#828A97]">/ 100 ({summary.grade})</span>}
              </div>
              <div className="mt-0.5 truncate text-xs text-[#828A97]">
                {summary.snapshot.domain}
              </div>
            </div>

            <div className="px-4 py-3.5">
              <div className="text-xs text-[#9CA3AF]">Tier-0 exposure</div>
              <div className="mt-1 flex items-baseline gap-1.5 tabular-nums">
                <span className="text-2xl font-semibold text-[#E5484D]">
                  {summary.health_score === null ? "N/A" : summary.exposure_percent + "%"}
                </span>
                <span className="text-xs text-[#828A97]">
                  {summary.non_tier0_controlling_tier0} / {summary.total_non_tier0_principals}
                </span>
              </div>
              <div className="mt-0.5 text-xs text-[#828A97]">Non-Tier-0 principals</div>
            </div>

            <div className="px-4 py-3.5">
              <div className="text-xs text-[#9CA3AF]">Findings by severity</div>
              <div className="mt-1.5 flex items-center gap-3 text-xs tabular-nums">
                <span className="flex items-center gap-1.5 text-[#F4F4F5]">
                  <span className="h-2 w-2 rounded-full bg-[#E5484D]" />
                  {summary.critical_findings} crit
                </span>
                <span className="flex items-center gap-1.5 text-[#F4F4F5]">
                  <span className="h-2 w-2 rounded-full bg-[#E5943C]" />
                  {summary.high_findings} high
                </span>
                <span className="flex items-center gap-1.5 text-[#9CA3AF]">
                  <span className="h-2 w-2 rounded-full bg-[#E5A93C]" />
                  {summary.medium_findings} med
                </span>
              </div>
              <div className="mt-1 text-xs text-[#828A97]">ANSSI &amp; tiering checks</div>
            </div>

            <div className="px-4 py-3.5">
              <div className="text-xs text-[#9CA3AF]">Directory scope</div>
              <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                <span className="text-2xl font-semibold text-[#F4F4F5]">
                  {summary.total_nodes}
                </span>
                <span className="text-xs text-[#828A97]">nodes</span>
                <span className="text-sm font-medium text-[#D4D4D8]">{summary.total_edges}</span>
                <span className="text-xs text-[#828A97]">edges</span>
              </div>
              <div className="mt-0.5 text-xs text-[#828A97]">
                {summary.tier0_count} Tier-0 objects
              </div>
            </div>
          </div>
        )}

        {/* Structured Findings List */}
        <div>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-[#F4F4F5]">
              Audit Findings ({findings.length})
            </h2>
            {revokedEdgeIds.length > 0 && (
              <span className="text-xs text-[#30A46C]">
                {revokedEdgeIds.length} change(s) staged in Remediation Plan
              </span>
            )}
          </div>

          {findings.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-[8px] border border-[#22242C] bg-[#111215] px-4 py-12 text-center">
              <Info className="h-7 w-7 text-[#9CA3AF]" />
              <p className="mt-2.5 text-sm font-medium text-[#F4F4F5]">
                No active findings under current snapshot state
              </p>
              <p className="mt-1 text-xs text-[#9CA3AF]">
                This result applies only to the evidence reviewed.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-[#22242C] rounded-[8px] border border-[#22242C] bg-[#111215]">
              {findings.map((finding) => {
                const allStaged =
                  finding.affected_edges.length > 0 &&
                  finding.affected_edges.every((eid) => revokedEdgeIds.includes(eid));
                return (
                <article
                  key={finding.id}
                  className="px-4 py-4 transition-colors hover:bg-[#18191E]/50 sm:px-5"
                >
                  <div className="flex flex-col justify-between gap-3 md:flex-row md:items-start">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2.5 text-xs">
                        <span className="flex items-center gap-1.5 font-medium capitalize">
                          <span
                            className={`h-2 w-2 rounded-full ${
                              SEV_DOT[finding.severity] ?? SEV_DOT.info
                            }`}
                          />
                          <span className={SEV_TEXT[finding.severity] ?? SEV_TEXT.info}>
                            {finding.severity}
                          </span>
                        </span>
                        <span className="font-mono text-[#828A97]">{finding.rule_id}</span>
                        <span className="text-[#323540]">·</span>
                        <span className="text-[#9CA3AF]">{finding.category}</span>
                        <span className="text-[#323540]">·</span>
                        <span className="tabular-nums text-[#9CA3AF]">
                          {finding.count} {finding.count === 1 ? "instance" : "instances"}
                        </span>
                      </div>

                      <h3 className="text-sm font-semibold text-[#F4F4F5]">{finding.title}</h3>
                      <p className="max-w-3xl text-[13px] leading-relaxed text-[#9CA3AF]">
                        {finding.description}
                      </p>

                      <div className="pt-1.5 text-[13px] leading-relaxed text-[#D4D4D8]">
                        <span className="font-medium text-[#F4F4F5]">Remediation: </span>
                        {finding.remediation}
                      </div>
                      {finding.reference && (
                        <div className="text-xs text-[#828A97]">
                          Basis: {finding.reference}
                        </div>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5 pt-0.5">
                      {finding.affected_nodes.length > 0 && (
                        <button
                          onClick={() => onInspectNode(finding.affected_nodes[0])}
                          className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 text-xs font-medium text-[#D4D4D8] transition-colors hover:border-[#323540] hover:text-[#F4F4F5]"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          Inspect
                        </button>
                      )}
                      {finding.affected_edges.length > 0 && (
                        <button
                          onClick={() => onSimulateEdges(finding.affected_edges)}
                          className={`flex h-8 items-center gap-1 rounded-[5px] border px-2.5 text-xs font-medium transition-colors ${
                            allStaged
                              ? "border-[#30A46C]/40 bg-[#0E1D16] text-[#30A46C]"
                              : "border-[#323540] bg-[#202229] text-[#F4F4F5] hover:bg-[#2A2D37]"
                          }`}
                        >
                          {allStaged ? (
                            <>
                              <Info className="h-3.5 w-3.5" />
                              In Plan ({finding.affected_edges.length})
                            </>
                          ) : (
                            <>
                              <Plus className="h-3.5 w-3.5" />
                              Add to Plan ({finding.affected_edges.length})
                            </>
                          )}
                        </button>
                      )}
                    </div>
                  </div>
                </article>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
