import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { api } from "../api";
import type { ADNode, NodeType } from "../types";

const NODE_TYPES: NodeType[] = [
  "User",
  "Group",
  "Computer",
  "Domain",
  "OU",
  "GPO",
  "Container",
  "CertTemplate",
  "Mailbox",
];

interface EntityModalProps {
  open: boolean;
  snapshotId?: string;
  initialNode: ADNode | null;
  domains: string[];
  onClose: () => void;
  onSaved: (node: ADNode, isNew: boolean) => void;
}

export function EntityModal({
  open,
  snapshotId,
  initialNode,
  domains,
  onClose,
  onSaved,
}: EntityModalProps) {
  const [domain, setDomain] = useState("");
  const [name, setName] = useState("");
  const [nodeType, setNodeType] = useState<NodeType>("User");
  const [tier, setTier] = useState<number>(2);
  const [highValue, setHighValue] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [dn, setDn] = useState("");
  const [sid, setSid] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setDomain("");
    if (initialNode) {
      setName(initialNode.name);
      setNodeType(initialNode.node_type);
      setTier(initialNode.tier);
      setHighValue(initialNode.high_value);
      setEnabled(initialNode.enabled);
      setDn(initialNode.distinguished_name);
      setSid(initialNode.sid ?? "");
      setDescription(initialNode.description);
    } else {
      setName("");
      setNodeType("User");
      setTier(2);
      setHighValue(false);
      setEnabled(true);
      setDn("");
      setSid("");
      setDescription("");
    }
  }, [open, initialNode]);

  if (!open) return null;

  const isEdit = Boolean(initialNode);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError("Entity name is required.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const payload = {
        snapshot_id: snapshotId,
        domain: isEdit ? undefined : domain || undefined,
        name: name.trim(),
        node_type: nodeType,
        tier,
        high_value: highValue || tier === 0,
        enabled,
        distinguished_name: dn.trim(),
        sid: sid.trim() || null,
        description: description.trim(),
      };
      const saved = initialNode
        ? await api.updateNode(initialNode.id, payload)
        : await api.createNode(payload);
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
      aria-labelledby="entity-modal-title"
      data-ui
    >
      <form
        onSubmit={handleSubmit}
        className="flex max-h-[90dvh] w-full max-w-md flex-col rounded-[8px] border border-[#323540] bg-[#111215]"
      >
        <div className="flex items-center justify-between border-b border-[#22242C] px-5 py-3.5">
          <h2 id="entity-modal-title" className="text-sm font-semibold text-[#F4F4F5]">
            {isEdit ? `Edit ${initialNode?.name}` : "New Directory Entity"}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close entity dialog"
            className="flex h-8 w-8 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-3.5 overflow-y-auto p-5 text-[13px]">
          <div>
            <label htmlFor="entity-name" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
              Name
            </label>
            <input
              id="entity-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. svc_backup, Domain Admins, SRV-APP01"
              className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] placeholder-[#828A97] hover:border-[#323540]"
            />
          </div>

          {!isEdit && domains.length > 1 && (
            <label className="block">
              Domain
              <select
                required
                value={domain}
                onChange={(event) => setDomain(event.target.value)}
                className="mt-1 h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[#F4F4F5]"
              >
                <option value="">Select a domain</option>
                {domains.map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </label>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="entity-type" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
                Entity type
              </label>
              <select
                id="entity-type"
                value={nodeType}
                onChange={(e) => {
                  const next = e.target.value as NodeType;
                  setNodeType(next);
                  if (!isEdit && (next === "Domain" || next === "CertTemplate")) {
                    setTier(0);
                    setHighValue(true);
                  }
                }}
                className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
              >
                {NODE_TYPES.map((nt) => (
                  <option key={nt} value={nt}>
                    {nt}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="entity-tier" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
                AD Tier
              </label>
              <select
                id="entity-tier"
                value={tier}
                onChange={(e) => {
                  const t = Number(e.target.value);
                  setTier(t);
                  if (t === 0) setHighValue(true);
                }}
                className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
              >
                <option value={0}>Tier 0 (Control plane)</option>
                <option value={1}>Tier 1 (Servers / Apps)</option>
                <option value={2}>Tier 2 (Workstations / Users)</option>
                <option value={99}>Unknown</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5 pt-0.5">
            <label className="flex items-center gap-2 text-xs text-[#D4D4D8]">
              <input
                type="checkbox"
                checked={highValue}
                onChange={(e) => setHighValue(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-[#323540] bg-[#09090B] accent-[#E4E4E7]"
              />
              High-value target
            </label>
            <label className="flex items-center gap-2 text-xs text-[#D4D4D8]">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-[#323540] bg-[#09090B] accent-[#E4E4E7]"
              />
              Account enabled
            </label>
          </div>

          <div>
            <label htmlFor="entity-dn" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
              Distinguished Name (optional)
            </label>
            <input
              id="entity-dn"
              type="text"
              value={dn}
              onChange={(e) => setDn(e.target.value)}
              placeholder="CN=svc_backup,OU=ServiceAccounts,DC=corp,DC=local"
              className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 font-mono text-xs text-[#F4F4F5] placeholder-[#828A97] hover:border-[#323540]"
            />
          </div>

          <div>
            <label htmlFor="entity-sid" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
              SID (optional)
            </label>
            <input
              id="entity-sid"
              type="text"
              value={sid}
              onChange={(e) => setSid(e.target.value)}
              placeholder="S-1-5-21-..."
              className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 font-mono text-xs text-[#F4F4F5] placeholder-[#828A97] hover:border-[#323540]"
            />
          </div>

          <div>
            <label htmlFor="entity-desc" className="mb-1 block text-xs font-medium text-[#9CA3AF]">
              Description (optional)
            </label>
            <input
              id="entity-desc"
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Role or audit notes"
              className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] placeholder-[#828A97] hover:border-[#323540]"
            />
          </div>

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
            disabled={busy || !name.trim()}
            className="h-8 rounded-[5px] bg-[#E4E4E7] px-3.5 text-xs font-medium text-[#09090B] hover:bg-[#FFFFFF] disabled:opacity-40"
          >
            {busy ? "Saving..." : isEdit ? "Save changes" : "Create entity"}
          </button>
        </div>
      </form>
    </div>
  );
}
