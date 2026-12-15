"use client";

import { CalendarClock, ListChecks, Trash2, X } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { useConfirm, useToast } from "./feedback";
import { DeleteButton, DueDate, FindingStatusBadge, SeverityBadge, SortTh, rowClick, severityRank, statusRank, useSort } from "./ui";
import { api, errorMessage } from "@/lib/api";
import { ASSET_TYPE_LABEL, FINDING_STATUS_LABEL } from "@/lib/constants";
import type { Finding, FindingStatus } from "@/lib/types";

type SortKey = "ref" | "title" | "project" | "severity" | "status" | "asset" | "due" | "evidence";

const SORT: Record<SortKey, (f: Finding) => string | number | null | undefined> = {
  ref: (f) => f.ref,
  title: (f) => f.title.toLowerCase(),
  project: (f) => f.project_name?.toLowerCase(),
  severity: (f) => severityRank(f.severity) * 100 - (f.cvss_score ?? 0),
  status: (f) => statusRank(f.status),
  asset: (f) => (f.asset_type ? ASSET_TYPE_LABEL[f.asset_type] : null),
  due: (f) => f.due_date,
  evidence: (f) => f.evidence_count ?? 0,
};

// Closing a finding requires a "Fixed" retest, so it is not offered here.
const BULK_STATUSES = (Object.keys(FINDING_STATUS_LABEL) as FindingStatus[]).filter((s) => s !== "closed");

/**
 * Sortable findings table with clickable rows and, for rows the user may edit, multi-select bulk actions
 * (status, due date, delete). Filtering is done by the caller.
 */
export function FindingsTable({
  findings,
  canEdit,
  showProject = false,
  showAssetType = false,
  showEvidence = false,
  onUpdated,
  onDeleted,
}: {
  findings: Finding[];
  canEdit: (f: Finding) => boolean;
  showProject?: boolean;
  showAssetType?: boolean;
  showEvidence?: boolean;
  onUpdated: (f: Finding) => void;
  onDeleted: (ids: string[]) => void;
}) {
  const router = useRouter();
  const toast = useToast();
  const confirm = useConfirm();
  const { sorted, sort, toggle } = useSort<Finding, SortKey>(findings, SORT, { key: "severity", dir: "asc" });
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [bulkStatus, setBulkStatus] = useState("");
  const [bulkDue, setBulkDue] = useState("");

  const editable = useMemo(() => sorted.filter(canEdit), [sorted, canEdit]);
  const selectable = editable.length > 0;
  // drop selections that are no longer visible (filters changed, rows deleted)
  const picked = editable.filter((f) => selected.has(f.id));
  const allPicked = selectable && picked.length === editable.length;

  function toggleOne(id: string) {
    setSelected((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function runBulk(label: string, rows: Finding[], fn: (f: Finding) => Promise<void>) {
    setBusy(true);
    let ok = 0;
    const failures: string[] = [];
    for (const f of rows) {
      try {
        await fn(f);
        ok++;
      } catch (e) {
        failures.push(`${f.ref}: ${errorMessage(e)}`);
      }
    }
    setBusy(false);
    if (ok) toast.success(`${label} ${ok} finding${ok === 1 ? "" : "s"}`);
    if (failures.length) toast.error(`${failures.length} failed\n${failures.slice(0, 3).join("\n")}`);
    if (!failures.length) setSelected(new Set());
  }

  async function applyStatus() {
    const status = bulkStatus as FindingStatus;
    const rows = picked.filter((f) => f.status !== status);
    await runBulk(`Set to “${FINDING_STATUS_LABEL[status]}”:`, rows, async (f) => {
      onUpdated(await api<Finding>(`/findings/${f.id}`, { method: "PUT", json: { status } }));
    });
    setBulkStatus("");
  }

  async function applyDue() {
    await runBulk("Due date updated on", picked, async (f) => {
      onUpdated(await api<Finding>(`/findings/${f.id}`, { method: "PUT", json: { due_date: bulkDue || null } }));
    });
    setBulkDue("");
  }

  async function deleteSelected() {
    const ok = await confirm({
      title: `Delete ${picked.length} finding${picked.length === 1 ? "" : "s"}?`,
      message: (
        <>
          <p>These findings and all of their evidence will be permanently deleted:</p>
          <ul className="mt-2 max-h-40 list-disc overflow-y-auto pl-5 text-xs">
            {picked.map((f) => (
              <li key={f.id}>
                {f.ref} – {f.title}
              </li>
            ))}
          </ul>
        </>
      ),
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    const deleted: string[] = [];
    await runBulk("Deleted", picked, async (f) => {
      await api(`/findings/${f.id}`, { method: "DELETE" });
      deleted.push(f.id);
    });
    onDeleted(deleted);
  }

  const th = (label: string, k: SortKey, className = "") => <SortTh label={label} k={k} sort={sort} onSort={toggle} className={className} />;

  return (
    <div className="card overflow-hidden">
      {picked.length > 0 && (
        <div className="flex flex-wrap items-center gap-3 border-b border-brand-200 bg-brand-50 px-4 py-2 text-sm" role="region" aria-label="Bulk actions">
          <span className="font-medium text-brand-900">{picked.length} selected</span>
          <span className="flex items-center gap-1">
            <ListChecks className="h-4 w-4 text-slate-500" aria-hidden />
            <select className="input h-8 w-auto py-1 text-sm" value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value)} disabled={busy} aria-label="New status">
              <option value="">Set status…</option>
              {BULK_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {FINDING_STATUS_LABEL[s]}
                </option>
              ))}
            </select>
            <button className="btn btn-secondary h-8 py-1" disabled={!bulkStatus || busy} onClick={applyStatus}>
              Apply
            </button>
          </span>
          <span className="flex items-center gap-1">
            <CalendarClock className="h-4 w-4 text-slate-500" aria-hidden />
            <input type="date" className="input h-8 w-auto py-1 text-sm" value={bulkDue} onChange={(e) => setBulkDue(e.target.value)} disabled={busy} aria-label="New due date" />
            <button className="btn btn-secondary h-8 py-1" disabled={!bulkDue || busy} onClick={applyDue}>
              Set due date
            </button>
          </span>
          <button className="btn h-8 py-1 text-red-700 hover:bg-red-50" disabled={busy} onClick={deleteSelected}>
            <Trash2 className="h-4 w-4" aria-hidden /> Delete
          </button>
          <button className="btn btn-ghost ml-auto h-8 py-1" onClick={() => setSelected(new Set())} disabled={busy}>
            <X className="h-4 w-4" aria-hidden /> Clear
          </button>
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="table-base">
          <thead>
            <tr>
              {selectable && (
                <th className="w-8">
                  <input
                    type="checkbox"
                    aria-label="Select all"
                    checked={allPicked}
                    ref={(el) => {
                      if (el) el.indeterminate = picked.length > 0 && !allPicked;
                    }}
                    onChange={() => setSelected(allPicked ? new Set() : new Set(editable.map((f) => f.id)))}
                  />
                </th>
              )}
              {th("Ref", "ref")}
              {th("Title", "title")}
              {showProject && th("Project", "project")}
              {th("Severity", "severity")}
              {th("Status", "status")}
              {showAssetType && th("Asset type", "asset")}
              {th("Due", "due")}
              {showEvidence && th("Evidence", "evidence")}
              {selectable && <th className="w-10" />}
            </tr>
          </thead>
          <tbody>
            {sorted.map((f) => {
              const can = canEdit(f);
              return (
                <tr key={f.id} className={`row-link ${selected.has(f.id) && can ? "bg-brand-50/60" : ""}`} onClick={rowClick(`/findings/${f.id}`, (h) => router.push(h))}>
                  {selectable && (
                    <td>
                      {can && (
                        <label className="-m-2 block cursor-pointer p-2">
                          <input type="checkbox" aria-label={`Select ${f.ref}`} checked={selected.has(f.id)} onChange={() => toggleOne(f.id)} />
                        </label>
                      )}
                    </td>
                  )}
                  <td className="whitespace-nowrap font-mono text-xs">{f.ref}</td>
                  <td>
                    <Link href={`/findings/${f.id}`} className="font-medium text-slate-900 hover:underline">
                      {f.title}
                    </Link>
                    {f.category && <div className="text-xs text-slate-500">{f.category}</div>}
                  </td>
                  {showProject && (
                    <td>
                      <Link href={`/projects/${f.project_id}`} className="text-slate-600 hover:underline">
                        {f.project_name}
                      </Link>
                    </td>
                  )}
                  <td>
                    <SeverityBadge severity={f.severity} score={f.cvss_score} />
                  </td>
                  <td>
                    <FindingStatusBadge status={f.status} />
                  </td>
                  {showAssetType && <td className="whitespace-nowrap text-xs">{f.asset_type ? ASSET_TYPE_LABEL[f.asset_type] : "—"}</td>}
                  <td className="text-xs">
                    <DueDate date={f.due_date} overdue={f.overdue} />
                  </td>
                  {showEvidence && <td className="text-xs">{f.evidence_count ?? 0}</td>}
                  {selectable && (
                    <td className="text-right">
                      {can && (
                        <DeleteButton
                          title="Delete finding"
                          message={
                            <>
                              Delete finding <b>{f.ref} – {f.title}</b>
                              {showProject && <> ({f.project_name})</>} and all of its evidence? This cannot be undone.
                            </>
                          }
                          onConfirm={async () => {
                            await api(`/findings/${f.id}`, { method: "DELETE" });
                            onDeleted([f.id]);
                            toast.success(`${f.ref} deleted`);
                          }}
                        />
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
