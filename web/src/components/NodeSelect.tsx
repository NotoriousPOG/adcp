import { useMemo, useState } from "react";
import { matchingOptions, optionPage, pageSize } from "../nodeOptions";
import type { NodeOption } from "../types";

interface Props {
  id: string;
  label: string;
  nodes: NodeOption[];
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}

export function NodeSelect({ id, label, nodes, value, onChange, placeholder }: Props) {
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(0);
  const large = nodes.length > pageSize;
  const matches = useMemo(() => matchingOptions(nodes, large ? filter : ""), [nodes, filter, large]);
  const selected = useMemo(() => nodes.find((n) => n.id === value), [nodes, value]);
  const { visible, current, pages } = optionPage(matches, selected, page);
  const style = "min-h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 py-1.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]";
  return (
    <div className="min-w-0 space-y-1">
      {large && (
        <>
          <input type="search" aria-label={`Filter ${label}`} placeholder="Name, domain, type or ID"
            className={style} value={filter} onChange={(event) => {
              setFilter(event.target.value);
              setPage(0);
            }} onKeyDown={(event) => {
              if (event.key === "Enter") event.preventDefault();
            }} />
          <div className="flex items-center justify-between text-xs text-[#9CA3AF]">
            <button type="button" disabled={current === 0} className="disabled:opacity-40"
              aria-label={`Previous ${label} page`} onClick={() => setPage(current - 1)}>Prev</button>
            <span aria-live="polite">{matches.length} {matches.length === 1 ? "match" : "matches"} · {current + 1}/{pages}</span>
            <button type="button" disabled={current + 1 >= pages} className="disabled:opacity-40"
              aria-label={`Next ${label} page`} onClick={() => setPage(current + 1)}>Next</button>
          </div>
        </>
      )}
      <select id={id} className={style} value={value} onChange={(event) => onChange(event.target.value)}>
        {placeholder && <option value="">{placeholder}</option>}
        {visible.map((n) => (
          <option key={n.id} value={n.id}>
            T{n.tier} · {n.name} ({n.node_type}) · {n.domain} · {n.id}
          </option>
        ))}
      </select>
    </div>
  );
}
