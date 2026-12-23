"use client";

import { ExternalLink, Pencil, Plus, Search, Sparkles } from "lucide-react";
import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { Metric, SeverityBar, StatusPill, Trend, onTimeRate, postureSentence, rateTone } from "@/components/ClientPosture";
import { CompanyModal } from "@/components/CompanyModal";
import { FindingsTable } from "@/components/FindingsTable";
import { useToast } from "@/components/feedback";
import {
  Breadcrumbs,
  DeleteButton,
  EmptyState,
  ErrorBox,
  Field,
  Modal,
  PageHeader,
  ProjectStatusBadge,
  Spinner,
  Tabs,
  formatDate,
  rowClick,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import {
  ASSET_ENVIRONMENT_LABEL,
  ASSET_TYPES,
  ASSET_TYPE_LABEL,
  FINDING_STATUS_LABEL,
  SEVERITIES,
  SEVERITY_COLOR,
  SEVERITY_LABEL,
  canEditClientAssets,
  canViewClients,
} from "@/lib/constants";
import type { Asset, AssetEnvironment, AssetSuggestion, AssetType, ClientAssets, ClientDetail, Company, Finding, Severity } from "@/lib/types";

type Tab = "overview" | "findings" | "assets";
const TABS: Tab[] = ["overview", "findings", "assets"];
const DASH = "\u2014";

// ---------------------------------------------------------------- overview
function Overview({ c }: { c: ClientDetail }) {
  const router = useRouter();
  const rate = onTimeRate(c.fixed_on_time, c.fixed_with_due);
  return (
    <div className="space-y-6">
      <section className="card overflow-hidden">
        <div className="space-y-4 px-5 py-4">
          <p className="text-sm leading-relaxed text-slate-700">{postureSentence(c)}</p>
          {c.open_total > 0 && <SeverityBar counts={c.open_by_severity} total={c.open_total} />}
          <Trend found={c.found_recent} fixed={c.fixed_recent} days={c.trend_days} />
        </div>
        <dl className="grid grid-cols-2 divide-slate-100 border-t border-slate-100 sm:grid-cols-4 sm:divide-x">
          <Metric label="Open issues" value={c.open_total} hint={`${c.findings_total} reported in total`} />
          <Metric
            label="Past due date"
            value={c.overdue}
            tone={c.overdue ? "text-red-700" : "text-slate-900"}
            hint={c.overdue ? `oldest ${c.oldest_overdue_days} days late` : "on schedule"}
          />
          <Metric
            label="Fixed on time"
            value={rate === null ? DASH : `${rate}%`}
            tone={rateTone(rate)}
            hint={c.fixed_with_due ? `${c.fixed_on_time} of ${c.fixed_with_due} fixes` : "no fixes with a due date yet"}
          />
          <Metric
            label="Average time to fix"
            value={c.avg_days_to_fix === null ? DASH : `${c.avg_days_to_fix} day${c.avg_days_to_fix === 1 ? "" : "s"}`}
            hint={c.avg_days_to_fix === null ? "nothing fixed yet" : "from report to fix"}
          />
        </dl>
      </section>

      {c.recurring.length > 0 && (
        <section>
          <h2 className="mb-2 text-sm font-semibold text-slate-700">Keeps coming back</h2>
          <ul className="flex flex-wrap gap-1.5">
            {c.recurring.map((r) => (
              <li key={r.category} className="rounded-md bg-slate-100 px-2 py-1 text-xs text-slate-700">
                {r.category}
                <span className="ml-1 text-slate-500">
                  ×{r.findings} in {r.projects} project{r.projects === 1 ? "" : "s"}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <h2 className="mb-2 text-sm font-semibold text-slate-700">Projects ({c.projects.length})</h2>
        {c.projects.length === 0 ? (
          <EmptyState>No projects for this client yet. Set the client on a project to see it here.</EmptyState>
        ) : (
          <div className="card overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Project</th>
                  <th>Status</th>
                  <th>Dates</th>
                  <th className="text-right">Open</th>
                  <th className="text-right">Past due</th>
                </tr>
              </thead>
              <tbody>
                {c.projects.map((p) => (
                  <tr key={p.id} className="row-link" onClick={rowClick(`/projects/${p.id}`, (h) => router.push(h))}>
                    <td>
                      <Link href={`/projects/${p.id}`} className="font-medium text-slate-900 hover:underline">
                        {p.name}
                      </Link>
                      {p.code && <span className="ml-2 font-mono text-xs text-slate-500">{p.code}</span>}
                    </td>
                    <td>
                      <ProjectStatusBadge status={p.status} />
                    </td>
                    <td className="whitespace-nowrap text-slate-600">
                      {p.start_date || p.end_date ? `${formatDate(p.start_date)} \u2013 ${formatDate(p.end_date)}` : DASH}
                    </td>
                    <td className="text-right">{p.open_total}</td>
                    <td className={`text-right ${p.overdue ? "font-semibold text-red-700" : ""}`}>{p.overdue}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// ---------------------------------------------------------------- findings
const canEdit = (f: Finding) => !!f.can_delete;

function ClientFindings({
  clientId,
  assets,
  status,
  severity,
  assetId,
  overdue,
  setParams,
}: {
  clientId: string;
  assets: Asset[];
  status: string;
  severity: string;
  assetId: string;
  overdue: boolean;
  setParams: (changes: Record<string, string>) => void;
}) {
  const [rows, setRows] = useState<Finding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  useEffect(() => {
    const qs = new URLSearchParams({ company_id: clientId });
    if (status !== "all") qs.set("status", status);
    if (severity) qs.set("severity", severity);
    if (assetId) qs.set("asset_id", assetId);
    if (overdue) qs.set("overdue", "true");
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
  }, [clientId, status, severity, assetId, overdue]);

  const shown = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return needle ? (rows ?? []).filter((f) => `${f.ref} ${f.title}`.toLowerCase().includes(needle)) : (rows ?? []);
  }, [rows, search]);
  const filtered = status !== "open" || !!severity || !!assetId || overdue;
  const asset = assets.find((a) => a.id === assetId);

  return (
    <div>
      <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
        <div className="relative w-full max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden />
          <input className="input pl-8" placeholder="Search title…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search findings" />
        </div>
        <select className="input w-auto" aria-label="Status" value={status} onChange={(e) => setParams({ status: e.target.value === "open" ? "" : e.target.value })}>
          <option value="open">All open</option>
          <option value="all">All statuses</option>
          {Object.entries(FINDING_STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <select className="input w-auto" aria-label="Severity" value={severity} onChange={(e) => setParams({ severity: e.target.value })}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {SEVERITY_LABEL[s]}
            </option>
          ))}
        </select>
        {(assets.length > 0 || assetId) && (
          <select className="input w-auto max-w-xs" aria-label="Asset" value={assetId} onChange={(e) => setParams({ asset: e.target.value })}>
            <option value="">All assets</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        )}
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={overdue} onChange={(e) => setParams({ overdue: e.target.checked ? "1" : "" })} />
          Overdue only
        </label>
        {filtered && (
          <button type="button" className="text-sm text-brand-700 hover:underline" onClick={() => setParams({ status: "", severity: "", asset: "", overdue: "" })}>
            Reset filters
          </button>
        )}
        {rows && <span className="ml-auto text-sm text-slate-500">{shown.length} findings</span>}
      </div>
      {asset && (
        <p className="mb-3 text-sm text-slate-600">
          Findings whose affected assets fall under <span className="font-mono text-slate-900">{asset.name}</span>.
        </p>
      )}
      <ErrorBox message={error} />
      {!rows && !error && <Spinner />}
      {rows && shown.length === 0 && <EmptyState>{filtered || search ? "No findings match these filters." : "No open findings for this client."}</EmptyState>}
      {rows && shown.length > 0 && (
        <FindingsTable
          findings={shown}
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

// ---------------------------------------------------------------- assets
function OpenCounts({ counts, total }: { counts: Record<Severity, number>; total: number }) {
  if (total === 0) return <span className="text-slate-400">None</span>;
  const present = SEVERITIES.filter((s) => counts[s] > 0);
  return (
    <span className="inline-flex flex-wrap gap-1" role="img" aria-label={present.map((s) => `${counts[s]} ${SEVERITY_LABEL[s]}`).join(", ")}>
      {present.map((s) => (
        <span
          key={s}
          className="inline-flex min-w-[1.5rem] justify-center rounded px-1.5 py-0.5 text-xs font-semibold text-white"
          style={{ backgroundColor: SEVERITY_COLOR[s] }}
          title={`${counts[s]} ${SEVERITY_LABEL[s].toLowerCase()}`}
        >
          {counts[s]}
        </span>
      ))}
    </span>
  );
}

function AssetModal({ clientId, asset, onClose, onSaved }: { clientId: string; asset: Asset | null; onClose: () => void; onSaved: (msg: string) => void }) {
  const [name, setName] = useState(asset?.name ?? "");
  const [assetType, setAssetType] = useState<AssetType>(asset?.asset_type ?? "web");
  const [environment, setEnvironment] = useState<AssetEnvironment | "">(asset?.environment ?? "");
  const [notes, setNotes] = useState(asset?.notes ?? "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    const json = { name, asset_type: assetType, environment: environment || null, notes };
    try {
      if (asset) await api(`/assets/${asset.id}`, { method: "PUT", json });
      else await api(`/clients/${clientId}/assets`, { method: "POST", json });
      onSaved(asset ? `${name} updated` : `${name} added`);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Modal title={asset ? "Edit asset" : "Add asset"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <ErrorBox message={error} />
        <Field label="Asset *" hint="URL, host name, IP address or app ID. A host covers all of its paths; *.example.com covers every subdomain.">
          <input
            className="input font-mono"
            required
            maxLength={500}
            placeholder="https://app.example.com"
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Type">
            <select className="input" value={assetType} onChange={(e) => setAssetType(e.target.value as AssetType)}>
              {ASSET_TYPES.map((t) => (
                <option key={t} value={t}>
                  {ASSET_TYPE_LABEL[t]}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Environment">
            <select className="input" value={environment} onChange={(e) => setEnvironment(e.target.value as AssetEnvironment | "")}>
              <option value="">Not set</option>
              {Object.entries(ASSET_ENVIRONMENT_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Field label="Notes">
          <textarea className="input" rows={3} maxLength={2000} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? "Saving…" : asset ? "Save" : "Add asset"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Suggestions({ clientId, items, onAdded }: { clientId: string; items: AssetSuggestion[]; onAdded: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);

  async function add(list: AssetSuggestion[]) {
    setBusy(list.length === 1 ? list[0].name : "*");
    let added = 0;
    const failed: string[] = [];
    for (const s of list) {
      try {
        await api(`/clients/${clientId}/assets`, { method: "POST", json: { name: s.name, asset_type: s.asset_type } });
        added++;
      } catch (e) {
        failed.push(`${s.name}: ${errorMessage(e)}`);
      }
    }
    setBusy(null);
    if (added) toast.success(list.length === 1 ? `${list[0].name} added` : `${added} assets added`);
    if (failed.length) toast.error(failed.join("\n"));
    onAdded();
  }

  return (
    <section className="card mt-6">
      <header className="flex flex-wrap items-center gap-2 border-b border-slate-100 px-5 py-3">
        <Sparkles className="h-4 w-4 text-brand-600" aria-hidden />
        <div className="min-w-0 flex-1">
          <h2 className="text-sm font-semibold text-slate-900">Found in findings, not in the inventory</h2>
          <p className="text-xs text-slate-500">Hosts and apps from this client&apos;s findings that no asset covers yet.</p>
        </div>
        {items.length > 1 && (
          <button className="btn btn-secondary" disabled={busy !== null} onClick={() => add(items)}>
            {busy === "*" ? "Adding…" : `Add all ${items.length}`}
          </button>
        )}
      </header>
      <ul className="divide-y divide-slate-100">
        {items.map((s) => (
          <li key={s.name} className="flex flex-wrap items-center gap-3 px-5 py-2.5">
            <span className="min-w-0 flex-1 truncate font-mono text-sm text-slate-900" title={s.name}>
              {s.name}
            </span>
            <span className="text-xs text-slate-500">{ASSET_TYPE_LABEL[s.asset_type]}</span>
            <span className="w-32 text-right text-xs text-slate-600">
              {s.findings_total} finding{s.findings_total === 1 ? "" : "s"}
              {s.open_total > 0 && <span className="font-medium text-slate-900"> · {s.open_total} open</span>}
            </span>
            <button className="btn btn-ghost px-2 text-brand-700" disabled={busy !== null} onClick={() => add([s])} aria-label={`Add ${s.name} to assets`}>
              <Plus className="h-4 w-4" aria-hidden /> {busy === s.name ? "Adding…" : "Add"}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function AssetsTab({
  clientId,
  data,
  reload,
  showFindings,
  canEdit,
}: {
  clientId: string;
  data: ClientAssets;
  reload: () => void;
  showFindings: (assetId: string) => void;
  canEdit: boolean;
}) {
  const toast = useToast();
  const [editing, setEditing] = useState<Asset | "new" | null>(null);
  const [q, setQ] = useState("");
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return needle ? data.assets.filter((a) => `${a.name} ${a.notes}`.toLowerCase().includes(needle)) : data.assets;
  }, [data.assets, q]);

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        {data.assets.length > 5 && (
          <div className="relative w-full max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden />
            <input className="input pl-8" placeholder="Search assets…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search assets" />
          </div>
        )}
        <p className="text-sm text-slate-500">A finding belongs to an asset when one of its affected assets falls under it. Click an asset to see its findings.</p>
        {canEdit && (
          <button className="btn btn-primary ml-auto" onClick={() => setEditing("new")}>
            <Plus className="h-4 w-4" aria-hidden /> Add asset
          </button>
        )}
      </div>

      {data.assets.length === 0 ? (
        <EmptyState>
          {canEdit ? (
            <>
              No assets yet. Add the client&apos;s web apps, APIs, hosts and mobile apps
              {data.suggestions.length > 0 ? ", or pick them from the suggestions below." : "."}
            </>
          ) : (
            "No assets yet. A manager or admin can add the client's web apps, APIs, hosts and mobile apps."
          )}
        </EmptyState>
      ) : shown.length === 0 ? (
        <EmptyState>No assets match.</EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                <th>Asset</th>
                <th>Type</th>
                <th>Environment</th>
                <th>Open findings</th>
                <th className="text-right">Total</th>
                <th>Last tested</th>
                <th>Projects</th>
                {canEdit && (
                  <th className="w-20">
                    <span className="sr-only">Actions</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {shown.map((a) => (
                <tr
                  key={a.id}
                  className="row-link"
                  onClick={(e) => {
                    // the actions cell also hosts the delete confirmation dialog
                    if (!(e.target as Element).closest("a, button, td[data-actions]")) showFindings(a.id);
                  }}
                >
                  <td className="max-w-md">
                    <button
                      type="button"
                      className="block max-w-full truncate text-left font-mono font-medium text-slate-900 hover:underline"
                      onClick={() => showFindings(a.id)}
                      title={`Show findings for ${a.name}`}
                    >
                      {a.name}
                    </button>
                    {a.notes && (
                      <div className="truncate text-xs text-slate-500" title={a.notes}>
                        {a.notes}
                      </div>
                    )}
                  </td>
                  <td className="whitespace-nowrap">{ASSET_TYPE_LABEL[a.asset_type]}</td>
                  <td className="whitespace-nowrap">{a.environment ? ASSET_ENVIRONMENT_LABEL[a.environment] : <span className="text-slate-400">{DASH}</span>}</td>
                  <td>
                    <OpenCounts counts={a.open_by_severity} total={a.open_total} />
                  </td>
                  <td className="text-right">{a.findings_total}</td>
                  <td className="whitespace-nowrap">{a.last_tested ? formatDate(a.last_tested) : <span className="text-slate-400">Never</span>}</td>
                  <td>
                    {a.projects.length === 0 ? (
                      <span className="text-slate-400">{DASH}</span>
                    ) : a.projects.length === 1 ? (
                      <Link href={`/projects/${a.projects[0].id}`} className="hover:underline">
                        {a.projects[0].name}
                      </Link>
                    ) : (
                      <span title={a.projects.map((p) => p.name).join("\n")}>{a.projects.length} projects</span>
                    )}
                  </td>
                  {canEdit && (
                    <td data-actions>
                      <span className="flex items-center justify-end">
                        <button className="btn btn-ghost px-2" onClick={() => setEditing(a)} aria-label={`Edit ${a.name}`} title="Edit asset">
                          <Pencil className="h-4 w-4" aria-hidden />
                        </button>
                        <DeleteButton
                          title="Remove asset"
                          message={
                            <>
                              Remove <b className="font-mono">{a.name}</b> from the inventory? Its findings are not changed.
                            </>
                          }
                          confirmLabel="Remove"
                          onConfirm={async () => {
                            await api(`/assets/${a.id}`, { method: "DELETE" });
                            toast.success(`${a.name} removed`);
                            reload();
                          }}
                        />
                      </span>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {canEdit && data.suggestions.length > 0 && <Suggestions clientId={clientId} items={data.suggestions} onAdded={reload} />}

      {editing && (
        <AssetModal
          clientId={clientId}
          asset={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            setEditing(null);
            toast.success(msg);
            reload();
          }}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------- page
function ClientPage() {
  const { id } = useParams<{ id: string }>();
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const { user } = useAuth();
  const toast = useToast();
  const [client, setClient] = useState<ClientDetail | null>(null);
  const [assets, setAssets] = useState<ClientAssets | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Company | null>(null);

  const tabParam = params.get("tab") as Tab | null;
  const tab: Tab = tabParam && TABS.includes(tabParam) ? tabParam : "overview";

  const loadClient = useCallback(() => {
    api<ClientDetail>(`/clients/${id}`)
      .then(setClient)
      .catch((e) => setError(errorMessage(e)));
  }, [id]);
  const loadAssets = useCallback(() => {
    api<ClientAssets>(`/clients/${id}/assets`)
      .then(setAssets)
      .catch((e) => setError(errorMessage(e)));
  }, [id]);
  useEffect(() => {
    loadClient();
    loadAssets();
  }, [loadClient, loadAssets]);

  function setParams(changes: Record<string, string>) {
    const next = new URLSearchParams(params.toString());
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value);
      else next.delete(key);
    }
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  if (user && !canViewClients(user.role)) {
    return <ErrorBox message="Client access required." />;
  }
  if (error && !client) return <ErrorBox message={error} />;
  if (!client) return <Spinner />;

  const assetCount = assets?.assets.length ?? client.asset_count;
  return (
    <div>
      <Breadcrumbs items={[{ label: "Clients", href: "/clients" }, { label: client.name }]} />
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-3">
            {client.name}
            <StatusPill status={client.status} />
          </span>
        }
        subtitle={
          <>
            {client.code && <span className="font-mono">{client.code} · </span>}
            {!client.active && "Inactive · "}
            {client.active_project_count} active of {client.project_count} project{client.project_count === 1 ? "" : "s"} · {assetCount} asset
            {assetCount === 1 ? "" : "s"}
          </>
        }
        actions={
          <>
            <Link href={`/findings?company=${client.id}`} className="btn btn-secondary">
              <ExternalLink className="h-4 w-4" aria-hidden /> Remediation tracker
            </Link>
            {user?.role === "admin" && (
              <button className="btn btn-secondary" onClick={() => setEditing({ id: client.id, name: client.name, code: client.code, active: client.active })}>
                <Pencil className="h-4 w-4" aria-hidden /> Edit client
              </button>
            )}
          </>
        }
      />
      <Tabs<Tab>
        tabs={[
          ["overview", "Overview"],
          ["findings", `Findings (${client.open_total} open)`],
          ["assets", `Assets (${assetCount})`],
        ]}
        active={tab}
        onChange={(t) => setParams({ tab: t === "overview" ? "" : t })}
      />
      {tab === "overview" && <Overview c={client} />}
      {tab === "findings" && (
        <ClientFindings
          clientId={client.id}
          assets={assets?.assets ?? []}
          status={params.get("status") ?? "open"}
          severity={params.get("severity") ?? ""}
          assetId={params.get("asset") ?? ""}
          overdue={params.get("overdue") === "1"}
          setParams={setParams}
        />
      )}
      {tab === "assets" &&
        (assets ? (
          <AssetsTab
            clientId={client.id}
            data={assets}
            reload={loadAssets}
            canEdit={canEditClientAssets(user?.role)}
            showFindings={(assetId) => setParams({ tab: "findings", asset: assetId, status: "all" })} />
        ) : (
          <Spinner />
        ))}
      {editing && (
        <CompanyModal
          company={editing}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            setEditing(null);
            toast.success(msg);
            loadClient();
          }}
        />
      )}
    </div>
  );
}

export default function ClientDetailPage() {
  return (
    <Suspense fallback={<Spinner />}>
      <ClientPage />
    </Suspense>
  );
}
