"use client";

import { AlarmClock, ArrowRight, Building2, CalendarClock, FolderKanban, ListTodo, ShieldCheck, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { CLIENT_STATUS, StatusPill, onTimeRate, rateTone } from "@/components/ClientPosture";
import { useAuth } from "@/components/AuthProvider";
import { ErrorBox, PageHeader, ProjectStatusBadge, Spinner, formatDate, rowClick } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { PROJECT_STATUS_LABEL, SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "@/lib/constants";
import type { ClientStatus, Dashboard, ProjectStatus, Severity } from "@/lib/types";

function StatCard({
  label,
  value,
  hint,
  href,
  icon: Icon,
  tone = "slate",
}: {
  label: string;
  value: number;
  hint: string;
  href: string;
  icon: LucideIcon;
  tone?: "slate" | "red" | "amber" | "brand";
}) {
  const tones = {
    slate: "bg-slate-100 text-slate-600",
    red: "bg-red-50 text-red-600",
    amber: "bg-amber-50 text-amber-600",
    brand: "bg-brand-50 text-brand-700",
  };
  return (
    <Link href={href} className="card group flex items-start gap-3 p-4 transition hover:border-brand-300 hover:shadow">
      <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${tones[tone]}`}>
        <Icon className="h-[18px] w-[18px]" aria-hidden />
      </span>
      <span className="min-w-0">
        <span className="block text-sm text-slate-600">{label}</span>
        <span className="block text-2xl font-semibold text-slate-900">{value}</span>
        <span className="block truncate text-xs text-slate-500 group-hover:text-brand-700">{hint}</span>
      </span>
    </Link>
  );
}

const SCOREBOARD_ROWS = 10;

/** A count that drills into the client's findings; zero stays a quiet, unlinked dash-like number. */
function CountLink({ value, href, tone, label }: { value: number; href: string; tone?: string; label: string }) {
  if (!value) return <span className="text-slate-300">0</span>;
  return (
    <Link href={href} className={`font-semibold hover:underline ${tone ?? "text-slate-900"}`} title={label}>
      {value}
    </Link>
  );
}

function OpenMix({ counts, total }: { counts: Record<Severity, number>; total: number }) {
  if (total === 0) return <span className="text-sm text-emerald-700">None open</span>;
  const present = SEVERITIES.filter((s) => counts[s] > 0);
  return (
    <div className="flex items-center gap-2">
      <span className="w-7 text-right font-semibold text-slate-900">{total}</span>
      <span
        className="flex h-2 w-28 overflow-hidden rounded-full bg-slate-100"
        role="img"
        aria-label={present.map((s) => `${counts[s]} ${SEVERITY_LABEL[s]}`).join(", ")}
        title={present.map((s) => `${counts[s]} ${SEVERITY_LABEL[s].toLowerCase()}`).join(" · ")}
      >
        {present.map((s) => (
          <span key={s} style={{ width: `${(counts[s] / total) * 100}%`, backgroundColor: SEVERITY_COLOR[s] }} />
        ))}
      </span>
    </div>
  );
}

function ClientScoreboard({ summary }: { summary: NonNullable<Dashboard["client_summary"]> }) {
  const router = useRouter();
  const clients = summary.companies.filter((c) => c.id !== null);
  const unassigned = summary.companies.find((c) => c.id === null);
  if (clients.length === 0 && !unassigned) return null;
  const totals = summary.totals;
  const rate = onTimeRate(totals.fixed_on_time, totals.fixed_with_due);
  const shown = clients.slice(0, SCOREBOARD_ROWS);

  return (
    <section className="card mt-6">
      <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <div>
          <h2 className="flex items-center gap-2 font-semibold">
            <Building2 className="h-4 w-4 text-slate-500" aria-hidden /> Clients
          </h2>
          <p className="text-sm text-slate-500">Worst first. Open a client for its projects, findings and assets, or click a number to jump to those findings.</p>
        </div>
        <Link href="/clients" className="inline-flex items-center gap-1 text-sm text-brand-700 hover:underline">
          All clients <ArrowRight className="h-3.5 w-3.5" aria-hidden />
        </Link>
      </div>

      {clients.length > 0 && (
        <div className="grid grid-cols-2 divide-slate-200 border-b border-slate-200 md:grid-cols-4 md:divide-x">
          {(["action", "watch", "ok"] as ClientStatus[]).map((s) => (
            <div key={s} className="px-5 py-4">
              <div className="flex items-center gap-2 text-sm font-medium text-slate-700">
                <span className={`h-3 w-3 rounded-full ${CLIENT_STATUS[s].dot}`} aria-hidden />
                {CLIENT_STATUS[s].label}
              </div>
              <div className={`mt-1 text-3xl font-semibold ${totals.clients_by_status[s] ? CLIENT_STATUS[s].text : "text-slate-300"}`}>
                {totals.clients_by_status[s]}
                <span className="ml-1.5 text-sm font-normal text-slate-500">of {clients.length}</span>
              </div>
              <div className="mt-0.5 text-xs text-slate-500">{CLIENT_STATUS[s].rule}</div>
            </div>
          ))}
          <div className="px-5 py-4">
            <div className="text-sm font-medium text-slate-700">Fixed on time</div>
            <div className={`mt-1 text-3xl font-semibold ${rateTone(rate)}`}>{rate === null ? "\u2014" : `${rate}%`}</div>
            <div className="mt-0.5 text-xs text-slate-500">
              {totals.fixed_with_due ? `${totals.fixed_on_time} of ${totals.fixed_with_due} fixes met the agreed date` : "No fixes with a due date yet"}
            </div>
          </div>
        </div>
      )}

      {shown.length > 0 && (
        <div className="overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                <th>Client</th>
                <th>Status</th>
                <th>Open issues</th>
                <th className="text-center">Critical</th>
                <th className="text-center">High</th>
                <th className="text-center">Late fixes</th>
                <th className="text-center">Awaiting retest</th>
                <th className="text-center">Fixed on time</th>
                <th>
                  <span className="sr-only">Links</span>
                </th>
              </tr>
            </thead>
            <tbody className="text-[15px]">
              {shown.map((c) => {
                const r = onTimeRate(c.fixed_on_time, c.fixed_with_due);
                const page = `/clients/${c.id}`;
                const findings = `${page}?tab=findings`;
                return (
                  <tr key={c.id} className="row-link" onClick={rowClick(page, (h) => router.push(h))}>
                    <td className="max-w-xs">
                      <Link href={page} className="block truncate font-medium hover:underline" title={`Open ${c.name}`}>
                        {c.name}
                      </Link>
                      <span className="block truncate text-xs text-slate-500">
                        {c.code && <span className="font-mono">{c.code} · </span>}
                        {c.active_project_count} active of {c.project_count} project{c.project_count === 1 ? "" : "s"}
                      </span>
                    </td>
                    <td>
                      <StatusPill status={c.status} />
                    </td>
                    <td>
                      <OpenMix counts={c.open_by_severity} total={c.open_total} />
                    </td>
                    <td className="text-center">
                      <CountLink value={c.open_by_severity.critical} href={`${findings}&severity=critical`} tone="text-red-800" label="Open critical findings" />
                    </td>
                    <td className="text-center">
                      <CountLink value={c.open_by_severity.high} href={`${findings}&severity=high`} tone="text-red-600" label="Open high findings" />
                    </td>
                    <td className="text-center">
                      <CountLink value={c.overdue} href={`${findings}&overdue=1`} tone="text-red-600" label="Findings past their due date" />
                    </td>
                    <td className="text-center">
                      <CountLink
                        value={c.pending_verification}
                        href={`${findings}&status=ready_for_retest`}
                        tone="text-amber-700"
                        label="Developers marked these as fixed"
                      />
                    </td>
                    <td className={`text-center font-semibold ${rateTone(r)}`}>{r === null ? "\u2014" : `${r}%`}</td>
                    <td className="whitespace-nowrap text-right text-sm">
                      <Link href={`/findings?company=${c.id}`} className="text-brand-700 hover:underline" title="Open this client in the remediation tracker">
                        Tracker
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {(clients.length > shown.length || (unassigned && unassigned.open_total > 0)) && (
        <div className="flex flex-wrap justify-between gap-2 border-t border-slate-200 px-5 py-3 text-sm text-slate-600">
          {unassigned && unassigned.open_total > 0 ? (
            <Link href="/findings?company=none" className="hover:underline">
              {unassigned.open_total} open issue{unassigned.open_total === 1 ? " is" : "s are"} on projects not linked to a client
            </Link>
          ) : (
            <span />
          )}
          {clients.length > shown.length && (
            <Link href="/clients" className="text-brand-700 hover:underline">
              Show all {clients.length} clients
            </Link>
          )}
        </div>
      )}
    </section>
  );
}

export default function DashboardPage() {
  const router = useRouter();
  const { user } = useAuth();
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<Dashboard>("/dashboard").then(setData).catch((e) => setError(errorMessage(e)));
  }, []);

  if (error) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;

  const totalOpen = SEVERITIES.reduce((n, s) => n + data.open_by_severity[s], 0);
  const max = Math.max(1, ...SEVERITIES.map((s) => data.open_by_severity[s]));

  return (
    <div>
      <PageHeader title={`Welcome back${user ? `, ${user.full_name.split(" ")[0]}` : ""}`} subtitle="Here is where things stand today." />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard label="Open findings" value={totalOpen} hint="View remediation tracker" href="/findings" icon={ListTodo} tone="brand" />
        <StatCard
          label="Past due date"
          value={data.overdue}
          hint={data.overdue ? "Chase these first" : "Nothing late"}
          href="/findings?overdue=1"
          icon={AlarmClock}
          tone={data.overdue > 0 ? "red" : "slate"}
        />
        <StatCard
          label="Due in 14 days"
          value={data.due_soon}
          hint="Coming up next"
          href="/findings?due=14"
          icon={CalendarClock}
          tone={data.due_soon > 0 ? "amber" : "slate"}
        />
        <StatCard
          label="Awaiting retest"
          value={data.ready_for_retest}
          hint={data.ready_for_retest ? "Developers say these are fixed" : "Nothing waiting"}
          href="/findings?status=ready_for_retest"
          icon={ShieldCheck}
          tone={data.ready_for_retest ? "amber" : "slate"}
        />
        <StatCard label="Projects" value={data.project_count} hint="View all projects" href="/projects" icon={FolderKanban} />
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <section className="card p-5">
          <h2 className="mb-4 font-semibold">Open findings by severity</h2>
          <div className="space-y-3">
            {SEVERITIES.map((s) => (
              <Link key={s} href={`/findings?severity=${s}`} className="-mx-2 flex items-center gap-3 rounded px-2 py-0.5 text-sm hover:bg-slate-50">
                <span className="w-16 font-medium">{SEVERITY_LABEL[s]}</span>
                <span className="h-5 flex-1 overflow-hidden rounded bg-slate-100">
                  <span
                    className="block h-full rounded"
                    style={{ width: `${(data.open_by_severity[s] / max) * 100}%`, backgroundColor: SEVERITY_COLOR[s] }}
                  />
                </span>
                <span className="w-8 text-right font-semibold">{data.open_by_severity[s]}</span>
              </Link>
            ))}
          </div>
        </section>

        <section className="card p-5">
          <h2 className="mb-4 font-semibold">Projects by status</h2>
          {Object.keys(data.project_status).length === 0 ? (
            <p className="text-sm text-slate-500">No projects yet.</p>
          ) : (
            <ul className="space-y-3">
              {(Object.keys(PROJECT_STATUS_LABEL) as ProjectStatus[])
                .filter((s) => data.project_status[s])
                .map((s) => (
                  <li key={s} className="flex items-center gap-3 text-sm">
                    <span className="w-28 shrink-0">
                      <ProjectStatusBadge status={s} />
                    </span>
                    <span className="h-2 flex-1 overflow-hidden rounded-full bg-slate-100">
                      <span className="block h-full rounded-full bg-ink-600" style={{ width: `${(data.project_status[s] / data.project_count) * 100}%` }} />
                    </span>
                    <span className="w-8 text-right font-semibold">{data.project_status[s]}</span>
                  </li>
                ))}
            </ul>
          )}
        </section>
      </div>

      {data.client_summary && <ClientScoreboard summary={data.client_summary} />}

      <section className="card mt-6">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3">
          <h2 className="font-semibold">Active projects</h2>
          <Link href="/projects" className="text-sm text-slate-600 hover:underline">
            View all
          </Link>
        </div>
        {data.active_projects.length === 0 ? (
          <p className="p-5 text-sm text-slate-500">No active projects.</p>
        ) : (
          <table className="table-base">
            <thead>
              <tr>
                <th>Project</th>
                <th>Status</th>
                <th>Start</th>
                <th>End</th>
              </tr>
            </thead>
            <tbody>
              {data.active_projects.map((p) => (
                <tr key={p.id} className="row-link" onClick={rowClick(`/projects/${p.id}`, (h) => router.push(h))}>
                  <td>
                    <Link href={`/projects/${p.id}`} className="font-medium hover:underline">
                      {p.name}
                    </Link>
                    {p.code && <span className="ml-2 text-xs text-slate-500">{p.code}</span>}
                  </td>
                  <td>
                    <ProjectStatusBadge status={p.status} />
                  </td>
                  <td>{formatDate(p.start_date)}</td>
                  <td className={p.late ? "font-semibold text-red-600" : ""}>
                    {formatDate(p.end_date)} {p.late && "· late"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
