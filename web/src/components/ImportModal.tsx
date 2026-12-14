import { useRef, useState } from "react";
import { Database, Download, FileSpreadsheet, Trash2, Upload, X } from "lucide-react";
import { api } from "../api";
import type { SnapshotMeta } from "../types";

interface ImportModalProps {
  open: boolean;
  onClose: () => void;
  onImported: (snapshot: SnapshotMeta) => Promise<void>;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function ImportModal({ open, onClose, onImported }: ImportModalProps) {
  const [files, setFiles] = useState<File[]>([]);
  const [name, setName] = useState("");
  const [fmt, setFmt] = useState("auto");
  const [dragActive, setDragActive] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  if (!open) return null;

  const appendFiles = (incoming: FileList | null) => {
    if (!incoming || incoming.length === 0) return;
    setError(null);
    setFiles((prev) => {
      const existing = new Map(prev.map((f) => [`${f.name}-${f.size}`, f]));
      for (const f of Array.from(incoming)) {
        existing.set(`${f.name}-${f.size}`, f);
      }
      return Array.from(existing.values());
    });
  };

  const removeFile = (idx: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleUpload = async () => {
    if (files.length === 0) {
      setError("Select one or more files (or a .zip archive) to import.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const snap = await api.importSnapshots(files, name, fmt);
      await onImported(snap);
      setFiles([]);
      setName("");
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleReloadSample = async () => {
    setBusy(true);
    setError(null);
    try {
      const snap = await api.loadSampleSnapshot();
      await onImported(snap);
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
      aria-labelledby="import-modal-title"
      data-ui
    >
      <div className="flex max-h-[90dvh] w-full max-w-lg flex-col rounded-[8px] border border-[#323540] bg-[#111215]">
        <div className="flex items-center justify-between border-b border-[#22242C] px-5 py-3.5">
          <h2 id="import-modal-title" className="text-sm font-semibold text-[#F4F4F5]">
            Import Directory Data
          </h2>
          <button
            onClick={onClose}
            aria-label="Close import dialog"
            className="flex h-8 w-8 items-center justify-center rounded-[5px] text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5 text-[13px]">
          <p className="leading-relaxed text-[#9CA3AF]">
            Upload single or paired files (<code className="text-[#D4D4D8]">nodes.csv</code> +{" "}
            <code className="text-[#D4D4D8]">relations.csv</code>) or a{" "}
            <code className="text-[#D4D4D8]">.zip</code> archive. Supports comma or semicolon ANSSI
            &amp; Neo4j CSV, BloodHound JSON, LDIF, and ADCP JSON.
          </p>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              appendFiles(e.dataTransfer.files);
            }}
            className={`flex flex-col items-center justify-center rounded-[6px] border border-dashed p-6 text-center transition-colors ${
              dragActive
                ? "border-[#E4E4E7] bg-[#18191E]"
                : "border-[#323540] bg-[#09090B] hover:border-[#52525B]"
            }`}
          >
            <Upload className="h-5 w-5 text-[#9CA3AF]" />
            <p className="mt-2 font-medium text-[#F4F4F5]">Drop CSV, JSON, LDIF, or ZIP files</p>
            <p className="mt-0.5 text-xs text-[#828A97]">
              Multiple files are merged into one snapshot automatically.
            </p>
            <input
              ref={fileInputRef}
              id="import-file-input"
              type="file"
              multiple
              accept=".csv,.tsv,.json,.ldif,.ldf,.zip"
              onChange={(e) => appendFiles(e.target.files)}
              className="sr-only"
            />
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="h-9 rounded-[5px] border border-[#323540] bg-[#18191E] px-3.5 text-xs font-medium text-[#F4F4F5] hover:bg-[#202229]"
              >
                Browse files
              </button>
              <a
                href="/api/templates/csv"
                download="adcp-template.csv"
                className="flex h-9 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#111215] px-3 text-xs font-medium text-[#9CA3AF] hover:border-[#323540] hover:text-[#F4F4F5]"
              >
                <Download className="h-3.5 w-3.5" />
                CSV template
              </a>
            </div>
          </div>

          {files.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs text-[#9CA3AF]">Selected ({files.length})</div>
              <ul className="max-h-36 divide-y divide-[#22242C] overflow-y-auto rounded-[6px] border border-[#22242C] bg-[#09090B]">
                {files.map((f, idx) => (
                  <li
                    key={`${f.name}-${f.size}`}
                    className="flex items-center justify-between gap-2 px-3 py-2 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <FileSpreadsheet className="h-3.5 w-3.5 shrink-0 text-[#9CA3AF]" />
                      <span className="truncate font-mono text-[#F4F4F5]">{f.name}</span>
                      <span className="shrink-0 tabular-nums text-[#828A97]">
                        {formatBytes(f.size)}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => removeFile(idx)}
                      aria-label={`Remove ${f.name}`}
                      className="flex h-7 w-7 shrink-0 items-center justify-center rounded text-[#828A97] hover:bg-[#202229] hover:text-[#E5484D]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="import-snapshot-name"
                className="mb-1 block text-xs font-medium text-[#9CA3AF]"
              >
                Snapshot name (optional)
              </label>
              <input
                id="import-snapshot-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="CORP Prod Q4"
                className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] placeholder-[#828A97] hover:border-[#323540]"
              />
            </div>

            <div>
              <label
                htmlFor="import-format-select"
                className="mb-1 block text-xs font-medium text-[#9CA3AF]"
              >
                Format
              </label>
              <select
                id="import-format-select"
                value={fmt}
                onChange={(e) => setFmt(e.target.value)}
                className="h-9 w-full rounded-[5px] border border-[#22242C] bg-[#09090B] px-2.5 text-[13px] text-[#F4F4F5] hover:border-[#323540]"
              >
                <option value="auto">Auto-detect</option>
                <option value="csv">ANSSI / Neo4j CSV</option>
                <option value="bloodhound">BloodHound JSON</option>
                <option value="ldif">LDIF / LDAP Dump</option>
                <option value="json">ADCP JSON</option>
              </select>
            </div>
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

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#22242C] px-5 py-3">
          <button
            type="button"
            onClick={handleReloadSample}
            disabled={busy}
            className="flex h-8 items-center gap-1.5 rounded-[5px] border border-[#22242C] bg-[#18191E] px-2.5 text-xs font-medium text-[#D4D4D8] hover:border-[#323540] hover:text-[#F4F4F5] disabled:opacity-50"
          >
            <Database className="h-3.5 w-3.5 text-[#9CA3AF]" />
            Reset sample
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="h-8 rounded-[5px] px-3 text-xs font-medium text-[#9CA3AF] hover:bg-[#202229] hover:text-[#F4F4F5]"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleUpload}
              disabled={busy || files.length === 0}
              className="h-8 rounded-[5px] bg-[#E4E4E7] px-3.5 text-xs font-medium text-[#09090B] hover:bg-[#FFFFFF] disabled:opacity-40"
            >
              {busy ? "Importing..." : `Import${files.length > 1 ? ` (${files.length})` : ""}`}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
