"use client";

import { Download, Search, X } from "lucide-react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { FindingsTable } from "@/components/FindingsTable";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { ASSET_TYPE_LABEL, FINDING_STATUS_LABEL, SEVERITIES, SEVERITY_LABEL } from "@/lib/constants";
import type { Company, Finding } from "@/lib/types";

function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // neutralise spreadsheet formulas
  return `"${s.replace(/"/g, '""')}"`;
}

function exportCsv(rows: Finding[]) {
  const header = ["Ref", "Title", "Project", "Severity", "CVSS", "Status", "Due date", "Overdue", "Asset type", "Category", "Affected assets"];
  const lines = rows.map((f) =>
    [
      f.ref,
      f.title,
      f.project_name,
      SEVERITY_LABEL[f.severity],
      f.cvss_score ?? "",
      FINDING_STATUS_LABEL[f.status],
      f.due_date ?? "",
      f.overdue ? "yes" : "",
      f.asset_type ? ASSET_TYPE_LABEL[f.asset_type] : "",
      f.category ?? "",
      (f.affected_assets ?? []).join("; "),
    ]
      .map(csvCell)
      .join(","),
  );
  const blob = new Blob(["\ufeff" + [header.map(csvCell).join(","), ...lines].join("\r\n")], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `remediation-tracker-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}

const canEdit = (f: Finding) => !!f.can_delete;

function Tracker() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const status = params.get("status") ?? "open";
  const severity = params.get("severity") ?? "";
  const overdue = params.get("overdue") === "1" || params.get("overdue") === "true";
  const dueRaw = params.get("due") ?? "";
  const due = /^\d{1,3}$/.test(dueRaw) ? dueRaw : "";
  const company = params.get("company") ?? "";
  const q = params.get("q") ?? "";
  const [search, setSearch] = useState(q);
  const [companyName, setCompanyName] = useState("");
  const [rows, setRows] = useState<Finding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const filtered = status !== "open" || !!severity || overdue || !!due || !!q || !!company;

  useEffect(() => {
    if (!company || company === "none") return;
    api<Company[]>("/companies")
      .then((list) => setCompanyName(list.find((c) => c.id === company)?.name ?? "Unknown client"))
      .catch(() => setCompanyName("Selected client"));
  }, [company]);

  function setParams(changes: Record<string, string>) {
    const next = new URLSearchParams(params.toString());
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }
  const setParam = (key: string, value: string) => setParams({ [key]: value });

  function clearFilters() {
    setSearch("");
    router.replace(pathname, { scroll: false });
  }

  useEffect(() => {
    const t = setTimeout(() => {
      if (search !== q) setParam("q", search);
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  useEffect(() => {
    const qs = new URLSearchParams();
    if (status !== "all") qs.set("status", status);
    if (severity) qs.set("severity", severity);
    if (overdue) qs.set("overdue", "true");
    else if (due) qs.set("due_within", due);
    if (company) qs.set("company_id", company);
    if (q) qs.set("q", q);
    let cancelled = false;
    api<Finding[]>(`/findings?${qs.toString()}`)
      .then((r) => {
        if (cancelled) return;
        setRows(r);
        setError(null);
      })
      .catch((e) => !cancelled && setError(errorMessage(e)));
    return () => {
      cancelled = true;
    };
  }, [status, severity, overdue, due, company, q]);

  return (
    <div>
      <PageHeader
        title="Remediation tracker"
        subtitle="Findings across all projects you can access"
        actions={
          <button className="btn btn-secondary" disabled={!rows?.length} onClick={() => rows && exportCsv(rows)}>
            <Download className="h-4 w-4" aria-hidden /> Export CSV
          </button>
        }
      />
      <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
        <div className="relative w-full max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden />
          <input className="input pl-8" placeholder="Search title…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search findings" />
        </div>
        <select className="input w-auto" aria-label="Status" value={status} onChange={(e) => setParam("status", e.target.value === "open" ? "" : e.target.value)}>
          <option value="open">All open</option>
          <option value="all">All statuses</option>
          {Object.entries(FINDING_STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <select className="input w-auto" aria-label="Severity" value={severity} onChange={(e) => setParam("severity", e.target.value)}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {SEVERITY_LABEL[s]}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={overdue} onChange={(e) => setParams({ overdue: e.target.checked ? "1" : "", due: "" })} />
          Overdue only
        </label>
        {company && (
          <span className="inline-flex items-center gap-1 rounded-full bg-brand-50 px-2.5 py-1 text-xs font-medium text-brand-800">
            Client: {company === "none" ? "Unassigned" : companyName || "\u2026"}
            <button type="button" className="rounded-full p-0.5 hover:bg-brand-100" aria-label="Remove client filter" onClick={() => setParam("company", "")}>
              <X className="h-3 w-3" aria-hidden />
            </button>
          </span>
        )}
        {due && !overdue && (
          <span className="inline-flex items-center gap-1 rounded-full bg-brand-50 px-2.5 py-1 text-xs font-medium text-brand-800">
            Due in {due} days
            <button type="button" className="rounded-full p-0.5 hover:bg-brand-100" aria-label="Remove due date filter" onClick={() => setParam("due", "")}>
              <X className="h-3 w-3" aria-hidden />
            </button>
          </span>
        )}
        {filtered && (
          <button type="button" className="text-sm text-brand-700 hover:underline" onClick={clearFilters}>
            Reset filters
          </button>
        )}
        {rows && <span className="ml-auto text-sm text-slate-500">{rows.length} findings</span>}
      </div>
      <ErrorBox message={error} />
      {!rows && !error && <Spinner />}
      {rows?.length === 0 && (
        <EmptyState>
          No findings match these filters.
          {filtered && (
            <>
              {" "}
              <button type="button" className="text-brand-700 hover:underline" onClick={clearFilters}>
                Reset filters
              </button>
            </>
          )}
        </EmptyState>
      )}
      {rows && rows.length > 0 && (
        <FindingsTable
          findings={rows}
          canEdit={canEdit}
          showProject
          showAssetType
          onUpdated={(f) =>
            setRows((prev) => {
              const list = prev ?? [];
              const old = list.find((x) => x.id === f.id);
              return list.map((x) => (x.id === f.id ? { ...old, ...f, project_name: old?.project_name ?? f.project_name } : x));
            })
          }
          onDeleted={(ids) => setRows((prev) => (prev ?? []).filter((x) => !ids.includes(x.id)))}
        />
      )}
    </div>
  );
}

export default function TrackerPage() {
  return (
    <Suspense fallback={<Spinner />}>
      <Tracker />
    </Suspense>
  );
}
