import type { NodeOption } from "./types";

export const pageSize = 100;

export function matchingOptions(nodes: NodeOption[], filter: string) {
  const term = filter.trim().toLowerCase();
  if (!term) return nodes;
  return nodes.filter((n) => [n.name, n.domain, n.id, n.node_type].some(
    (field) => field.toLowerCase().includes(term)
  ));
}

export function optionPage(matches: NodeOption[], selected: NodeOption | undefined, page: number) {
  const pages = Math.max(1, Math.ceil(matches.length / pageSize));
  const current = Math.min(page, pages - 1);
  const visible = matches.slice(current * pageSize, (current + 1) * pageSize);
  // A controlled native select must always contain its current value.
  if (selected && !visible.some((n) => n.id === selected.id)) visible.unshift(selected);
  return { visible, current, pages };
}
