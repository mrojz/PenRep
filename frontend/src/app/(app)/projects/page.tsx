"use client";

import { Plus, Search } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { useToast } from "@/components/feedback";
import { DeleteButton, EmptyState, ErrorBox, PageHeader, ProjectStatusBadge, SortTh, Spinner, formatDate, rowClick, useSort } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { PROJECT_ROLE_LABEL, PROJECT_STATUS_LABEL, PROJECT_TYPE_LABEL, SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "@/lib/constants";
import type { Project } from "@/lib/types";

type SortKey = "name" | "type" | "status" | "start" | "open";
const STATUS_ORDER = Object.keys(PROJECT_STATUS_LABEL);
const SORT: Record<SortKey, (p: Project) => string | number | null | undefined> = {
  name: (p) => p.name.toLowerCase(),
  type: (p) => PROJECT_TYPE_LABEL[p.project_type],
  status: (p) => STATUS_ORDER.indexOf(p.status),
  start: (p) => p.start_date,
  open: (p) => -(p.stats?.open ?? 0),
};

function myRole(p: Project) {
  const a = p.access;
  return a.role ? PROJECT_ROLE_LABEL[a.role] : a.is_pm ? "Project manager" : a.is_admin ? "Admin" : a.is_manager ? "Manager" : a.is_pentester ? "Pentester" : "—";
}

export default function ProjectsPage() {
  const { user } = useAuth();
  const router = useRouter();
  const toast = useToast();
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => {
    api<Project[]>("/projects").then(setProjects).catch((e) => setError(errorMessage(e)));
  }, []);

  const filtered = useMemo(
    () =>
      (projects ?? []).filter(
        (p) =>
          (!status || p.status === status) &&
          (!q || `${p.name} ${p.code ?? ""} ${p.company?.name ?? ""} ${p.business_unit ?? ""}`.toLowerCase().includes(q.toLowerCase())),
      ),
    [projects, q, status],
  );
  const { sorted, sort, toggle } = useSort<Project, SortKey>(filtered, SORT, { key: "start", dir: "desc" });
  const th = (label: string, k: SortKey) => <SortTh label={label} k={k} sort={sort} onSort={toggle} />;

  return (
    <div>
      <PageHeader
        title="Projects"
        subtitle="Penetration testing engagements you can access"
        actions={
          user?.role !== "developer" && (
            <Link href="/projects/new" className="btn btn-primary">
              <Plus className="h-4 w-4" aria-hidden /> New project
            </Link>
          )
        }
      />
      <div className="mb-4 flex flex-wrap gap-3">
        <div className="relative w-full max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden />
          <input className="input pl-8" placeholder="Search name, code, company…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search projects" />
        </div>
        <select className="input w-auto" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          {Object.entries(PROJECT_STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </div>
      <ErrorBox message={error} />
      {!projects && !error && <Spinner />}
      {projects && filtered.length === 0 && <EmptyState>No projects found.</EmptyState>}
      {filtered.length > 0 && (
        <div className="card overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                {th("Project", "name")}
                {th("Type", "type")}
                {th("Status", "status")}
                {th("Dates", "start")}
                {th("Open findings", "open")}
                <th>My role</th>
                <th className="w-10" />
              </tr>
            </thead>
            <tbody>
              {sorted.map((p) => (
                <tr key={p.id} className="row-link" onClick={rowClick(`/projects/${p.id}`, (h) => router.push(h))}>
                  <td>
                    <Link href={`/projects/${p.id}`} className="font-medium hover:underline">
                      {p.name}
                    </Link>
                    <div className="text-xs text-slate-500">
                      {[p.code, p.company?.name, p.business_unit].filter(Boolean).join(" · ")}
                    </div>
                  </td>
                  <td className="whitespace-nowrap">{PROJECT_TYPE_LABEL[p.project_type]}</td>
                  <td>
                    <ProjectStatusBadge status={p.status} />
                  </td>
                  <td className="whitespace-nowrap text-xs">
                    {p.end_date ? `${formatDate(p.start_date)} – ${formatDate(p.end_date)}` : `From ${formatDate(p.start_date)}`}
                  </td>
                  <td>
                    <div className="flex gap-1">
                      {SEVERITIES.filter((s) => p.stats?.by_severity[s]).map((s) => (
                        <span
                          key={s}
                          title={`${p.stats?.by_severity[s]} ${SEVERITY_LABEL[s]}`}
                          className="rounded px-1.5 py-0.5 text-xs font-semibold text-white"
                          style={{ backgroundColor: SEVERITY_COLOR[s] }}
                        >
                          {p.stats?.by_severity[s]}
                        </span>
                      ))}
                      {!p.stats?.open && <span className="text-xs text-emerald-700">None open</span>}
                    </div>
                  </td>
                  <td className="whitespace-nowrap text-xs">{myRole(p)}</td>
                  <td className="text-right">
                    {p.access.can_manage && (
                      <DeleteButton
                        title="Delete project"
                        message={
                          <>
                            Delete <b>{p.name}</b> with all {p.stats?.total ?? 0} finding(s) and their evidence? This cannot be undone.
                          </>
                        }
                        onConfirm={async () => {
                          await api(`/projects/${p.id}`, { method: "DELETE" });
                          setProjects((prev) => (prev ?? []).filter((x) => x.id !== p.id));
                          toast.success(`${p.name} deleted`);
                        }}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
