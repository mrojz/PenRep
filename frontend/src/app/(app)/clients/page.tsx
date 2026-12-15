"use client";

import { AlertTriangle, ArrowRight, CheckCircle2, ChevronDown, LayoutGrid, List, Pencil, Plus, Search } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { CLIENT_STATUS, Metric, SeverityBar, StatusPill, Trend, needsAttention, onTimeRate, postureSentence, rateTone } from "@/components/ClientPosture";
import { CompanyModal } from "@/components/CompanyModal";
import { useToast } from "@/components/feedback";
import { DeleteButton, EmptyState, ErrorBox, PageHeader, ProjectStatusBadge, SortTh, Spinner, rowClick, useSort } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "@/lib/constants";
import type { ClientOverview, ClientStats, Company } from "@/lib/types";

type View = "cards" | "table";
const VIEW_KEY = "penrep.clients.view";

type SortKey = "name" | "status" | "open" | "overdue" | "rate" | "fix" | "projects";
const STATUS_ORDER = Object.keys(CLIENT_STATUS);
const SORT: Record<SortKey, (c: ClientStats) => string | number | null> = {
  name: (c) => c.name.toLowerCase(),
  status: (c) => STATUS_ORDER.indexOf(c.status),
  open: (c) => -c.open_total,
  overdue: (c) => -c.overdue,
  rate: (c) => onTimeRate(c.fixed_on_time, c.fixed_with_due),
  fix: (c) => c.avg_days_to_fix,
  projects: (c) => -c.project_count,
};

function companyParam(c: ClientStats) {
  return c.id ?? "none";
}

function ClientCard({
  c,
  trendDays,
  isAdmin,
  onEdit,
  onDelete,
}: {
  c: ClientStats;
  trendDays: number;
  isAdmin: boolean;
  onEdit: () => void;
  onDelete: () => Promise<void>;
}) {
  const [showProjects, setShowProjects] = useState(false);
  const rate = onTimeRate(c.fixed_on_time, c.fixed_with_due);
  const base = `/findings?company=${companyParam(c)}`;
  return (
    <article className="card flex flex-col">
      <header className="flex items-start justify-between gap-3 px-5 pt-5">
        <div className="min-w-0">
          <h2 className="truncate text-lg font-semibold text-slate-900">
            {c.id ? (
              <Link href={`/clients/${c.id}`} className="hover:text-brand-700 hover:underline">
                {c.name}
              </Link>
            ) : (
              c.name
            )}
          </h2>
          <p className="text-xs text-slate-500">
            {c.id ? c.code || "Client" : "Projects not linked to a client"} · {c.active_project_count} active of {c.project_count} project
            {c.project_count === 1 ? "" : "s"}
          </p>
        </div>
        <StatusPill status={c.status} />
      </header>

      <p className="px-5 pt-3 text-sm leading-relaxed text-slate-700">{postureSentence(c)}</p>

      {c.open_total > 0 && (
        <div className="px-5 pt-4">
          <SeverityBar counts={c.open_by_severity} total={c.open_total} />
        </div>
      )}

      <dl className="mt-5 grid grid-cols-3 divide-x divide-slate-100 border-y border-slate-100">
        <Metric label="Past due date" value={c.overdue} tone={c.overdue ? "text-red-700" : "text-slate-900"} hint={c.overdue ? `oldest ${c.oldest_overdue_days} days late` : "on schedule"} />
        <Metric
          label="Fixed on time"
          value={rate === null ? "\u2014" : `${rate}%`}
          tone={rateTone(rate)}
          hint={c.fixed_with_due ? `${c.fixed_on_time} of ${c.fixed_with_due} fixes` : "no fixes with a due date yet"}
        />
        <Metric label="Average time to fix" value={c.avg_days_to_fix === null ? "\u2014" : `${c.avg_days_to_fix} day${c.avg_days_to_fix === 1 ? "" : "s"}`} hint={c.avg_days_to_fix === null ? "nothing fixed yet" : "from report to fix"} />
      </dl>

      <div className="flex-1 space-y-4 px-5 py-4">
        <Trend found={c.found_recent} fixed={c.fixed_recent} days={trendDays} />

        {c.recurring.length > 0 && (
          <div>
            <div className="mb-1.5 text-xs font-medium text-slate-500">Keeps coming back</div>
            <ul className="flex flex-wrap gap-1.5">
              {c.recurring.slice(0, 4).map((r) => (
                <li
                  key={r.category}
                  className="rounded-md bg-slate-100 px-2 py-1 text-xs text-slate-700"
                  title={`${r.findings} findings across ${r.projects} project${r.projects === 1 ? "" : "s"}`}
                >
                  {r.category}
                  <span className="ml-1 text-slate-500">×{r.findings}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {c.projects.length > 0 && (
          <div>
            <button
              type="button"
              className="flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-800"
              aria-expanded={showProjects}
              onClick={() => setShowProjects((x) => !x)}
            >
              <ChevronDown className={`h-3.5 w-3.5 transition ${showProjects ? "" : "-rotate-90"}`} aria-hidden />
              Projects ({c.projects.length})
            </button>
            {showProjects && (
              <ul className="mt-2 divide-y divide-slate-100 rounded-md border border-slate-100">
                {c.projects.map((p) => (
                  <li key={p.id}>
                    <Link href={`/projects/${p.id}`} className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-slate-50">
                      <span className="min-w-0 flex-1 truncate">{p.name}</span>
                      <ProjectStatusBadge status={p.status} />
                      <span className="w-20 text-right text-xs text-slate-500">
                        {p.open_total} open{p.overdue ? <span className="text-red-700"> · {p.overdue} late</span> : null}
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      <footer className="flex flex-wrap items-center gap-2 border-t border-slate-100 px-5 py-3">
        {c.id && (
          <Link href={`/clients/${c.id}`} className="btn btn-secondary">
            View client <ArrowRight className="h-4 w-4" aria-hidden />
          </Link>
        )}
        {c.open_total > 0 ? (
          <Link href={base} className="btn btn-ghost">
            Open issues
          </Link>
        ) : (
          <span className="text-sm text-slate-500">Nothing to chase</span>
        )}
        {c.overdue > 0 && (
          <Link href={`${base}&overdue=1`} className="btn btn-ghost text-red-700 hover:bg-red-50">
            Past due ({c.overdue})
          </Link>
        )}
        {isAdmin && c.id && (
          <span className="ml-auto flex items-center">
            <button className="btn btn-ghost px-2" onClick={onEdit} aria-label={`Edit ${c.name}`} title="Edit company">
              <Pencil className="h-4 w-4" aria-hidden />
            </button>
            <DeleteButton
              title="Delete company"
              message={
                <>
                  Delete <b>{c.name}</b>? Companies still used by projects or users cannot be deleted.
                </>
              }
              onConfirm={onDelete}
            />
          </span>
        )}
      </footer>
    </article>
  );
}

function ClientsTable({
  rows,
  trendDays,
  isAdmin,
  onEdit,
  onDelete,
}: {
  rows: ClientStats[];
  trendDays: number;
  isAdmin: boolean;
  onEdit: (c: ClientStats) => void;
  onDelete: (c: ClientStats) => Promise<void>;
}) {
  const router = useRouter();
  const { sorted, sort, toggle } = useSort<ClientStats, SortKey>(rows, SORT, { key: "status", dir: "asc" });
  const th = (label: string, k: SortKey, className = "") => <SortTh label={label} k={k} sort={sort} onSort={toggle} className={className} />;
  return (
    <div className="card overflow-x-auto">
      <table className="table-base">
        <thead>
          <tr>
            {th("Client", "name")}
            {th("Status", "status")}
            {th("Open issues", "open")}
            {th("Past due", "overdue")}
            {th("Fixed on time", "rate")}
            {th("Avg. time to fix", "fix")}
            <th>Last {trendDays} days</th>
            {th("Projects", "projects")}
            {isAdmin && <th className="w-20" />}
          </tr>
        </thead>
        <tbody>
          {sorted.map((c) => {
            const rate = onTimeRate(c.fixed_on_time, c.fixed_with_due);
            const base = `/findings?company=${companyParam(c)}`;
            return (
              <tr key={companyParam(c)} className={c.id ? "row-link" : undefined} onClick={c.id ? rowClick(`/clients/${c.id}`, (h) => router.push(h)) : undefined}>
                <td>
                  {c.id ? (
                    <Link href={`/clients/${c.id}`} className="font-medium hover:underline">
                      {c.name}
                    </Link>
                  ) : (
                    <span className="font-medium">{c.name}</span>
                  )}
                  <div className="text-xs text-slate-500">{c.id ? c.code || "Client" : "Not linked to a client"}</div>
                </td>
                <td>
                  <StatusPill status={c.status} />
                </td>
                <td>
                  {c.open_total > 0 ? (
                    <Link href={base} className="flex gap-1" aria-label={`${c.open_total} open issues`}>
                      {SEVERITIES.filter((s) => c.open_by_severity[s]).map((s) => (
                        <span
                          key={s}
                          title={`${c.open_by_severity[s]} ${SEVERITY_LABEL[s]}`}
                          className="rounded px-1.5 py-0.5 text-xs font-semibold text-white"
                          style={{ backgroundColor: SEVERITY_COLOR[s] }}
                        >
                          {c.open_by_severity[s]}
                        </span>
                      ))}
                    </Link>
                  ) : (
                    <span className="text-xs text-emerald-700">None open</span>
                  )}
                </td>
                <td className="whitespace-nowrap">
                  {c.overdue > 0 ? (
                    <Link href={`${base}&overdue=1`} className="font-semibold text-red-700 hover:underline" title={`Oldest ${c.oldest_overdue_days} days late`}>
                      {c.overdue}
                      <span className="ml-1 text-xs font-normal">({c.oldest_overdue_days}d)</span>
                    </Link>
                  ) : (
                    <span className="text-slate-500">0</span>
                  )}
                </td>
                <td className={`whitespace-nowrap font-semibold ${rateTone(rate)}`} title={c.fixed_with_due ? `${c.fixed_on_time} of ${c.fixed_with_due} fixes` : "No fixes with a due date yet"}>
                  {rate === null ? "\u2014" : `${rate}%`}
                </td>
                <td className="whitespace-nowrap">{c.avg_days_to_fix === null ? "\u2014" : `${c.avg_days_to_fix} day${c.avg_days_to_fix === 1 ? "" : "s"}`}</td>
                <td className="whitespace-nowrap text-xs text-slate-600">
                  {c.found_recent} reported · <span className={c.fixed_recent >= c.found_recent && (c.found_recent || c.fixed_recent) ? "text-emerald-700" : ""}>{c.fixed_recent} fixed</span>
                </td>
                <td className="whitespace-nowrap">
                  {c.project_count}
                  {c.active_project_count > 0 && <span className="text-xs text-slate-500"> · {c.active_project_count} active</span>}
                </td>
                {isAdmin && (
                  <td className="whitespace-nowrap text-right">
                    {c.id && (
                      <span className="inline-flex items-center">
                        <button className="btn btn-ghost px-2" onClick={() => onEdit(c)} aria-label={`Edit ${c.name}`} title="Edit company">
                          <Pencil className="h-4 w-4" aria-hidden />
                        </button>
                        <DeleteButton
                          title="Delete company"
                          message={
                            <>
                              Delete <b>{c.name}</b>? Companies still used by projects or users cannot be deleted.
                            </>
                          }
                          onConfirm={() => onDelete(c)}
                        />
                      </span>
                    )}
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ViewToggle({ view, onChange }: { view: View; onChange: (v: View) => void }) {
  const opts: { v: View; label: string; Icon: typeof List }[] = [
    { v: "cards", label: "Cards", Icon: LayoutGrid },
    { v: "table", label: "Table", Icon: List },
  ];
  return (
    <div className="ml-auto inline-flex rounded-md bg-white p-0.5 ring-1 ring-inset ring-slate-200" role="group" aria-label="Display">
      {opts.map(({ v, label, Icon }) => (
        <button
          key={v}
          type="button"
          aria-pressed={view === v}
          onClick={() => onChange(v)}
          className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-sm font-medium ${
            view === v ? "bg-slate-900 text-white" : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
          }`}
        >
          <Icon className="h-4 w-4" aria-hidden />
          {label}
        </button>
      ))}
    </div>
  );
}

export default function ClientsPage() {
  const { user } = useAuth();
  const [data, setData] = useState<ClientOverview | null>(null);
  const [companies, setCompanies] = useState<Company[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [attentionOnly, setAttentionOnly] = useState(false);
  const toast = useToast();
  const [editing, setEditing] = useState<Company | "new" | null>(null);
  const [view, setView] = useState<View>("cards");

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- read persisted preference after hydration
    if (localStorage.getItem(VIEW_KEY) === "table") setView("table");
  }, []);
  const changeView = (v: View) => {
    setView(v);
    localStorage.setItem(VIEW_KEY, v);
  };

  const load = useCallback(() => {
    api<ClientOverview>("/clients/overview").then(setData).catch((e) => setError(errorMessage(e)));
    api<Company[]>("/companies").then(setCompanies).catch(() => undefined);
  }, []);
  useEffect(load, [load]);

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (data?.companies ?? []).filter(
      (c) => (!attentionOnly || needsAttention(c)) && (!needle || `${c.name} ${c.code}`.toLowerCase().includes(needle)),
    );
  }, [data, q, attentionOnly]);

  if (user && user.role !== "admin" && user.role !== "manager") {
    return <ErrorBox message="Management access required." />;
  }

  const isAdmin = user?.role === "admin";
  const t = data?.totals;
  // "Unassigned" is not a client; it only counts when no companies exist yet.
  const clientCount = data ? data.companies.filter((c) => c.id !== null).length || data.companies.length : 0;
  const rate = t ? onTimeRate(t.fixed_on_time, t.fixed_with_due) : null;
  const editClient = (c: ClientStats) => {
    const company = companies.find((x) => x.id === c.id);
    if (company) setEditing(company);
  };
  const deleteClient = async (c: ClientStats) => {
    await api(`/companies/${c.id}`, { method: "DELETE" });
    toast.success(`${c.name} deleted`);
    load();
  };

  return (
    <div>
      <PageHeader
        title="Clients"
        subtitle="Who needs attention, and are issues being fixed on time?"
        actions={
          isAdmin && (
            <button className="btn btn-primary" onClick={() => setEditing("new")}>
              <Plus className="h-4 w-4" aria-hidden /> New company
            </button>
          )
        }
      />
      <ErrorBox message={error} />
      {!data && !error && <Spinner />}
      {data && t && (
        <>
          <section className="card mb-6 overflow-hidden">
            <div className={`flex items-start gap-3 px-5 py-4 ${t.needs_attention ? "bg-amber-50" : "bg-emerald-50"}`}>
              {t.needs_attention ? (
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" aria-hidden />
              ) : (
                <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" aria-hidden />
              )}
              <div>
                <p className="font-semibold text-slate-900">
                  {t.needs_attention
                    ? `${t.needs_attention} of ${clientCount} client${clientCount === 1 ? "" : "s"} need${t.needs_attention === 1 ? "s" : ""} attention`
                    : "All clients are on track"}
                </p>
                <p className="text-sm text-slate-600">
                  A client needs attention when a critical or high-severity issue is open, or a fix is past its agreed date.
                </p>
              </div>
            </div>
            <dl className="grid grid-cols-2 divide-slate-100 border-t border-slate-100 sm:grid-cols-4 sm:divide-x">
              <Metric label="Open issues" value={t.open_total} hint={`across ${t.projects} projects`} />
              <Metric
                label="Past due date"
                value={t.overdue}
                tone={t.overdue ? "text-red-700" : "text-slate-900"}
                hint={t.open_total ? `${Math.round((t.overdue / t.open_total) * 100)}% of open issues` : undefined}
              />
              <Metric
                label="Fixed on time"
                value={rate === null ? "\u2014" : `${rate}%`}
                tone={rateTone(rate)}
                hint={t.fixed_with_due ? `${t.fixed_on_time} of ${t.fixed_with_due} fixes` : "no fixes with a due date yet"}
              />
              <Metric label={`Last ${t.trend_days} days`} value={`${t.found_recent} / ${t.fixed_recent}`} hint="reported / fixed" />
            </dl>
          </section>

          {clientCount > 0 && (
            <div className="mb-4 flex flex-wrap items-center gap-3">
              {clientCount > 3 && (
                <>
                  <div className="relative w-full max-w-xs">
                    <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden />
                    <input className="input pl-8" placeholder="Search clients…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search clients" />
                  </div>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={attentionOnly} onChange={(e) => setAttentionOnly(e.target.checked)} />
                    Needs attention only
                  </label>
                </>
              )}
              <ViewToggle view={view} onChange={changeView} />
            </div>
          )}

          {clientCount === 0 ? (
            <EmptyState>No clients yet.{isAdmin && " Create a company and link projects to it to see their posture here."}</EmptyState>
          ) : shown.length === 0 ? (
            <EmptyState>No clients match.</EmptyState>
          ) : view === "table" ? (
            <ClientsTable rows={shown} trendDays={t.trend_days} isAdmin={isAdmin} onEdit={editClient} onDelete={deleteClient} />
          ) : (
            <div className="grid gap-6 xl:grid-cols-2">
              {shown.map((c) => (
                <ClientCard
                  key={companyParam(c)}
                  c={c}
                  trendDays={t.trend_days}
                  isAdmin={isAdmin}
                  onEdit={() => editClient(c)}
                  onDelete={() => deleteClient(c)}
                />
              ))}
            </div>
          )}
          {isAdmin && t.companies === 0 && clientCount > 0 && (
            <p className="mt-4 text-sm text-slate-500">
              Tip: create a company for each client and set it on their projects to get a separate posture card per client.
            </p>
          )}
        </>
      )}
      {editing && (
        <CompanyModal
          company={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            setEditing(null);
            toast.success(msg);
            load();
          }}
        />
      )}
    </div>
  );
}
