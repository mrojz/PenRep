"use client";

import { Download, Plus, Search } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { EMPTY_PROJECT, ProjectForm, toPayload, type ProjectFormValues } from "@/components/ProjectForm";
import { LoginFlowsPanel } from "@/components/LoginFlowsPanel";
import { ChecklistTab } from "@/components/ChecklistTab";
import { useAiEnabled } from "@/components/AiAssistant";
import { WebRetestButton } from "@/components/WebRetest";
import { FindingsTable } from "@/components/FindingsTable";
import { useConfirm, useNavigationGuard, useToast, useUnsavedChanges } from "@/components/feedback";
import { Breadcrumbs, DeleteButton, EmptyState, ErrorBox, Field, PageHeader, ProjectStatusBadge, Spinner, Tabs, formatDate } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { FINDING_STATUS_LABEL, MARKUP_HINT, PROJECT_ROLE_HELP, PROJECT_ROLE_LABEL, SEVERITIES, SEVERITY_LABEL } from "@/lib/constants";
import type { DistributionEntry, Finding, Project, ProjectRole, User } from "@/lib/types";

const TABS = [
  ["findings", "Findings"],
  ["checklist", "Checklist"],
  ["details", "Details"],
  ["team", "Team"],
  ["report", "Report"],
] as const;
type Tab = (typeof TABS)[number][0];

function projectToForm(p: Project): ProjectFormValues {
  return {
    ...EMPTY_PROJECT,
    name: p.name,
    code: p.code ?? "",
    company_id: p.company_id ?? "",
    business_unit: p.business_unit ?? "",
    project_type: p.project_type,
    status: p.status,
    start_date: p.start_date ?? "",
    end_date: p.end_date ?? "",
    description: p.description ?? "",
    scope: p.scope ?? "",
    out_of_scope: p.out_of_scope ?? "",
    methodology: p.methodology ?? "",
  };
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

// ---------------- Findings tab ----------------
function FindingsTab({ project }: { project: Project }) {
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const { can_test, can_retest, is_developer } = project.access;

  const load = useCallback(
    () =>
      api<Finding[]>(`/projects/${project.id}/findings`)
        .then(setFindings)
        .catch((e) => setError(errorMessage(e))),
    [project.id],
  );
  useEffect(() => {
    load();
  }, [load]);

  const needle = q.trim().toLowerCase();
  const shown = (findings ?? []).filter(
    (f) =>
      (!status || (status === "open" ? !["closed", "risk_accepted", "false_positive"].includes(f.status) : f.status === status)) &&
      (!severity || f.severity === severity) &&
      (!needle || `${f.ref} ${f.title} ${f.category ?? ""} ${(f.affected_assets ?? []).join(" ")}`.toLowerCase().includes(needle)),
  );
  const filtered = !!(needle || status || severity);

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="relative w-full max-w-xs">
          <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-400" aria-hidden />
          <input className="input pl-8" placeholder="Search ref, title, asset…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search findings" />
        </div>
        <select className="input w-auto" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
          <option value="">All statuses</option>
          <option value="open">All open</option>
          {Object.entries(FINDING_STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <select className="input w-auto" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {SEVERITY_LABEL[s]}
            </option>
          ))}
        </select>
        {findings && (
          <span className="text-sm text-slate-500">
            {filtered ? `${shown.length} of ${findings.length}` : findings.length} finding{findings.length === 1 ? "" : "s"}
          </span>
        )}
        {can_retest && (
          <div className="ml-auto flex flex-wrap gap-2">
            <WebRetestButton
              projectId={project.id}
              label="Retest open findings"
              findings={(findings ?? [])
                .filter((f) => !["closed", "risk_accepted", "false_positive"].includes(f.status))
                .map((f) => ({ id: f.id, ref: f.ref, title: f.title }))}
              onFinished={load}
            />
            {can_test && (
              <Link href={`/projects/${project.id}/findings/new`} className="btn btn-primary">
                <Plus className="h-4 w-4" aria-hidden /> Add finding
              </Link>
            )}
          </div>
        )}
      </div>
      {is_developer && (
        <p className="mb-3 text-sm text-slate-600">
          You can read every finding in this project. When a fix is ready, open the finding and choose “Mark as fixed”: it becomes
          pending verification until a pentester confirms the fix.
        </p>
      )}
      <ErrorBox message={error} />
      {!findings && !error && <Spinner />}
      {findings?.length === 0 && (
        <EmptyState>
          No findings yet.
          {can_test && (
            <>
              {" "}
              <Link href={`/projects/${project.id}/findings/new`} className="font-medium text-brand-700 hover:underline">
                Add the first finding
              </Link>
            </>
          )}
        </EmptyState>
      )}
      {findings && findings.length > 0 && shown.length === 0 && (
        <EmptyState>
          No findings match these filters.{" "}
          <button
            className="font-medium text-brand-700 hover:underline"
            onClick={() => {
              setQ("");
              setStatus("");
              setSeverity("");
            }}
          >
            Clear filters
          </button>
        </EmptyState>
      )}
      {shown.length > 0 && (
        <FindingsTable
          findings={shown}
          canEdit={() => can_test}
          showEvidence
          onUpdated={(u) => setFindings((prev) => (prev ?? []).map((x) => (x.id === u.id ? { ...x, ...u } : x)))}
          onDeleted={(ids) => setFindings((prev) => (prev ?? []).filter((x) => !ids.includes(x.id)))}
        />
      )}
    </div>
  );
}

// ---------------- Details tab ----------------
function DetailsTab({ project, onSaved }: { project: Project; onSaved: (p: Project) => void }) {
  const router = useRouter();
  const toast = useToast();
  const [values, setValues] = useState(() => projectToForm(project));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { can_manage, can_edit_meta } = project.access;
  const dirty = can_edit_meta && !same(values, projectToForm(project));
  useUnsavedChanges("project-details", dirty);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const saved = await api<Project>(`/projects/${project.id}`, { method: "PUT", json: toPayload(values, can_manage) });
      onSaved(saved);
      setValues(projectToForm(saved));
      toast.success("Project details saved");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <form onSubmit={save} className="space-y-4">
        <ErrorBox message={error} />
        <div className="card p-5">
          <ProjectForm values={values} onChange={setValues} canManage={can_manage} canEditMeta={can_edit_meta} />
          {can_edit_meta && (
            <div className="mt-4 flex items-center justify-end gap-3">
              {dirty && <span className="text-sm text-amber-700">Unsaved changes</span>}
              <button className="btn btn-primary" disabled={busy || !dirty}>
                {busy ? "Saving…" : "Save details"}
              </button>
            </div>
          )}
        </div>
      </form>
      {project.access.can_test && <LoginFlowsPanel projectId={project.id} />}
      {can_manage && (
        <div className="card border-red-200 p-5">
          <h3 className="font-semibold text-red-700">Danger zone</h3>
          <p className="mb-3 text-sm text-slate-600">Deleting a project removes all of its findings and evidence.</p>
          <DeleteButton
            title="Delete project"
            className="btn btn-danger"
            message={
              <>
                Delete <b>{project.name}</b> with all findings and evidence? This cannot be undone.
              </>
            }
            onConfirm={async () => {
              await api(`/projects/${project.id}`, { method: "DELETE" });
              toast.success(`${project.name} deleted`);
              router.push("/projects");
            }}
          >
            Delete project
          </DeleteButton>
        </div>
      )}
    </div>
  );
}

// ---------------- Team tab ----------------
const teamValues = (p: Project) => ({
  members: p.members.map(({ user_id, role }) => ({ user_id, role })),
  pm: p.project_manager?.id ?? "",
  reviewer: p.reviewer?.id ?? "",
});

function TeamTab({ project, onSaved }: { project: Project; onSaved: (p: Project) => void }) {
  const toast = useToast();
  const [users, setUsers] = useState<User[]>([]);
  const [members, setMembers] = useState(project.members.map(({ user_id, role }) => ({ user_id, role })));
  const [pm, setPm] = useState(project.project_manager?.id ?? "");
  const [reviewer, setReviewer] = useState(project.reviewer?.id ?? "");
  const [addUser, setAddUser] = useState("");
  const [addRole, setAddRole] = useState<ProjectRole>("tester");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const canManage = project.access.can_manage;
  const dirty = canManage && !same({ members, pm, reviewer }, teamValues(project));
  useUnsavedChanges("project-team", dirty);

  useEffect(() => {
    api<User[]>("/users").then(setUsers).catch((e) => setError(errorMessage(e)));
  }, []);

  const names = useMemo(() => {
    const map: Record<string, string> = {};
    project.members.forEach((m) => (map[m.user_id] = m.name));
    users.forEach(
      (u) =>
        (map[u.id] = `${u.full_name} (@${u.username})${u.company_name ? ` – ${u.company_name}` : ""}${u.active ? "" : " – inactive"}`),
    );
    return map;
  }, [users, project.members]);

  const available = users.filter((u) => u.active && !members.some((m) => m.user_id === u.id));

  async function save() {
    setError(null);
    setBusy(true);
    try {
      const saved = await api<Project>(`/projects/${project.id}`, {
        method: "PUT",
        json: { members, project_manager_id: pm || null, reviewer_id: reviewer || null },
      });
      onSaved(saved);
      const next = teamValues(saved);
      setMembers(next.members);
      setPm(next.pm);
      setReviewer(next.reviewer);
      toast.success("Team saved");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <ErrorBox message={error} />
      <div className="card p-5">
        <h3 className="mb-1 font-semibold">Project manager (optional)</h3>
        <p className="mb-3 text-sm text-slate-500">Can view the project and update its schedule, status and scope. Does not edit findings.</p>
        <select className="input max-w-md" value={pm} onChange={(e) => setPm(e.target.value)} disabled={!canManage}>
          <option value="">— No project manager —</option>
          {users
            .filter((u) => (u.active && u.role !== "developer") || u.id === pm)
            .map((u) => (
              <option key={u.id} value={u.id}>
                {u.full_name} (@{u.username})
              </option>
            ))}
        </select>
      </div>

      <div className="card p-5">
        <h3 className="mb-1 font-semibold">Reviewer (optional)</h3>
        <p className="mb-3 text-sm text-slate-500">
          Shown as the change approver and in “Reviewer Information” of the report. Defaults to the project manager.
        </p>
        <select className="input max-w-md" value={reviewer} onChange={(e) => setReviewer(e.target.value)} disabled={!canManage}>
          <option value="">— No reviewer —</option>
          {users
            .filter((u) => (u.active && u.role !== "developer") || u.id === reviewer)
            .map((u) => (
              <option key={u.id} value={u.id}>
                {u.full_name} (@{u.username})
              </option>
            ))}
        </select>
      </div>

      <div className="card">
        <div className="border-b border-slate-200 px-5 py-3">
          <h3 className="font-semibold">Team members</h3>
          <ul className="mt-1 text-xs text-slate-500">
            {(Object.keys(PROJECT_ROLE_HELP) as ProjectRole[]).map((r) => (
              <li key={r}>
                <b>{PROJECT_ROLE_LABEL[r]}:</b> {PROJECT_ROLE_HELP[r]}
              </li>
            ))}
          </ul>
        </div>
        <table className="table-base">
          <thead>
            <tr>
              <th>Member</th>
              <th className="w-48">Role</th>
              {canManage && <th className="w-20" />}
            </tr>
          </thead>
          <tbody>
            {members.map((m, i) => (
              <tr key={m.user_id}>
                <td>{names[m.user_id] ?? m.user_id}</td>
                <td>
                  <select
                    className="input"
                    value={m.role}
                    disabled={!canManage}
                    onChange={(e) => setMembers(members.map((x, j) => (j === i ? { ...x, role: e.target.value as ProjectRole } : x)))}
                  >
                    {Object.entries(PROJECT_ROLE_LABEL).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                </td>
                {canManage && (
                  <td>
                    <button className="btn btn-ghost text-red-600" onClick={() => setMembers(members.filter((_, j) => j !== i))}>
                      Remove
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
        {canManage && (
          <div className="flex flex-wrap items-end gap-3 p-5">
            <Field label="Add member" className="min-w-[260px] flex-1">
              <select
                className="input"
                value={addUser}
                onChange={(e) => {
                  setAddUser(e.target.value);
                  const picked = users.find((u) => u.id === e.target.value);
                  if (picked?.role === "developer") setAddRole("developer");
                }}
              >
                <option value="">Select user…</option>
                {available.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.full_name} (@{u.username}){u.company_name ? ` – ${u.company_name}` : ""}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Role">
              <select className="input" value={addRole} onChange={(e) => setAddRole(e.target.value as ProjectRole)}>
                {Object.entries(PROJECT_ROLE_LABEL)
                  .filter(([k]) => users.find((u) => u.id === addUser)?.role !== "developer" || k === "developer")
                  .map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </select>
            </Field>
            <button
              className="btn btn-secondary"
              disabled={!addUser}
              onClick={() => {
                setMembers([...members, { user_id: addUser, role: addRole }]);
                setAddUser("");
              }}
            >
              Add
            </button>
          </div>
        )}
      </div>
      {canManage && (
        <div className="sticky bottom-0 z-10 -mx-1 flex items-center justify-end gap-3 border-t border-slate-200 bg-slate-50/95 px-1 py-3 backdrop-blur">
          {dirty && <span className="text-sm text-amber-700">Unsaved changes</span>}
          <button className="btn btn-primary" onClick={save} disabled={!dirty || busy}>
            {busy ? "Saving?" : "Save team"}
          </button>
        </div>
      )}
    </div>
  );
}

// ---------------- Report tab ----------------
const TYPE_SHORT: Partial<Record<Project["project_type"], string>> = {
  web: "Web App",
  api: "API",
  mobile: "Mobile App",
  network_internal: "Internal Network",
  network_external: "External Network",
  cloud: "Cloud",
  wireless: "Wireless",
  red_team: "Red Team",
};
const EMPTY_DIST: DistributionEntry = { name: "", department: "", organization: "", contact: "" };
const DIST_COLUMNS = [
  ["name", "Name"],
  ["department", "Department"],
  ["organization", "Organization"],
  ["contact", "Contact information"],
] as const;

function reportValues(p: Project) {
  return {
    summary: p.executive_summary ?? "",
    conclusion: p.conclusion ?? "",
    version: p.report_version ?? "1.0",
    title: p.report_title ?? "",
    description: p.report_description ?? "",
    distribution: (p.distribution_list ?? []) as DistributionEntry[],
  };
}
type ReportValues = ReturnType<typeof reportValues>;

function ReportTab({ project, onSaved }: { project: Project; onSaved: (p: Project) => void }) {
  const toast = useToast();
  const confirm = useConfirm();
  const [v, setV] = useState<ReportValues>(() => reportValues(project));
  const set = <K extends keyof ReportValues>(key: K, value: ReportValues[K]) => setV((prev) => ({ ...prev, [key]: value }));
  const [includeInfo, setIncludeInfo] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const aiEnabled = useAiEnabled();
  const canEdit = project.access.can_test;
  const defaultTitle = [project.name, TYPE_SHORT[project.project_type], "Pen Testing Report"].filter(Boolean).join(" ");
  const dirty = canEdit && !same(v, reportValues(project));
  useUnsavedChanges("project-report", dirty);

  async function save(): Promise<boolean> {
    setError(null);
    setBusy("save");
    try {
      const saved = await api<Project>(`/projects/${project.id}`, {
        method: "PUT",
        json: {
          executive_summary: v.summary,
          conclusion: v.conclusion,
          report_version: v.version || null,
          report_title: v.title.trim() || null,
          report_description: v.description.trim() || null,
          distribution_list: v.distribution
            .map((d) => ({
              name: (d.name ?? "").trim(),
              department: (d.department ?? "").trim(),
              organization: (d.organization ?? "").trim(),
              contact: (d.contact ?? "").trim(),
            }))
            .filter((d) => d.name || d.department || d.organization || d.contact),
        },
      });
      onSaved(saved);
      setV(reportValues(saved));
      return true;
    } catch (err) {
      setError(errorMessage(err));
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function download(format: "docx" | "pdf") {
    if (dirty) {
      if (!(await save())) return;
      toast.success("Changes saved");
    }
    setBusy(format);
    setError(null);
    try {
      const res = await fetch(`/api/projects/${project.id}/report?format=${format}&include_info=${includeInfo}`, { credentials: "same-origin" });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.detail ? String(body.detail) : `Report generation failed (${res.status})`);
      }
      const disposition = res.headers.get("content-disposition") ?? "";
      const name = /filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1] ?? /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? `report.${format}`;
      const url = URL.createObjectURL(await res.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = decodeURIComponent(name);
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(null);
    }
  }

  async function generate(kind: "executive_summary" | "conclusion") {
    const key = kind === "executive_summary" ? "summary" : "conclusion";
    if (
      v[key].trim() &&
      !(await confirm({
        title: "Replace with an AI draft?",
        message: "The current text is replaced by a draft written from this project's findings. You can still edit it before saving.",
        confirmLabel: "Replace text",
      }))
    )
      return;
    setError(null);
    setBusy(kind);
    try {
      const r = await api<{ text: string }>("/ai/report-text", { json: { project_id: project.id, kind } });
      set(key, r.text);
      toast.info("AI draft inserted. Review it, then save.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  }

  const aiButton = (kind: "executive_summary" | "conclusion") =>
    canEdit && aiEnabled ? (
      <button type="button" className="btn btn-secondary mt-2 text-sm" disabled={busy !== null} onClick={() => generate(kind)}>
        {busy === kind ? "Generating…" : "✨ Auto generate with AI"}
      </button>
    ) : null;

  return (
    <div className="space-y-4">
      <div className="card flex flex-wrap items-center justify-between gap-4 p-5">
        <div>
          <h3 className="font-semibold">Generate report</h3>
          <p className="text-sm text-slate-500">
            False positives are always excluded.{canEdit && " Unsaved changes below are saved automatically before download."}
          </p>
          <label className="mt-2 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={includeInfo} onChange={(e) => setIncludeInfo(e.target.checked)} />
            Include informational findings
          </label>
        </div>
        <div className="flex gap-2">
          <button className="btn btn-primary" disabled={busy !== null} onClick={() => download("docx")}>
            <Download className="h-4 w-4" aria-hidden /> {busy === "docx" ? "Preparing…" : "Word (.docx)"}
          </button>
          <button className="btn btn-secondary" disabled={busy !== null} onClick={() => download("pdf")}>
            <Download className="h-4 w-4" aria-hidden /> {busy === "pdf" ? "Preparing…" : "PDF"}
          </button>
        </div>
      </div>
      <ErrorBox message={error} />
      <div className="card space-y-4 p-5">
        <div className="grid gap-4 md:grid-cols-[1fr_220px_140px]">
          <Field label="Report title" hint="Leave empty to use the default shown.">
            <input className="input" value={v.title} placeholder={defaultTitle} onChange={(e) => set("title", e.target.value)} disabled={!canEdit} maxLength={300} />
          </Field>
          <Field label="Revision description" hint="e.g. Proactive Report, Retest Report">
            <input
              className="input"
              value={v.description}
              placeholder="Proactive Report"
              onChange={(e) => set("description", e.target.value)}
              disabled={!canEdit}
              maxLength={200}
            />
          </Field>
          <Field label="Report version">
            <input className="input" value={v.version} onChange={(e) => set("version", e.target.value)} disabled={!canEdit} maxLength={20} />
          </Field>
        </div>
        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="label mb-0">Document distribution list</span>
            {canEdit && (
              <button type="button" className="btn btn-ghost text-sm" onClick={() => set("distribution", [...v.distribution, { ...EMPTY_DIST }])}>
                <Plus className="h-4 w-4" aria-hidden /> Add recipient
              </button>
            )}
          </div>
          {v.distribution.length === 0 ? (
            <p className="text-sm text-slate-500">No recipients. The report will contain an empty distribution row.</p>
          ) : (
            <table className="table-base">
              <thead>
                <tr>
                  {DIST_COLUMNS.map(([, label]) => (
                    <th key={label}>{label}</th>
                  ))}
                  {canEdit && <th className="w-20" />}
                </tr>
              </thead>
              <tbody>
                {v.distribution.map((d, i) => (
                  <tr key={i}>
                    {DIST_COLUMNS.map(([key, label]) => (
                      <td key={key}>
                        <input
                          className="input"
                          aria-label={label}
                          value={d[key] ?? ""}
                          maxLength={200}
                          disabled={!canEdit}
                          onChange={(e) => set("distribution", v.distribution.map((x, j) => (j === i ? { ...x, [key]: e.target.value } : x)))}
                        />
                      </td>
                    ))}
                    {canEdit && (
                      <td>
                        <button type="button" className="btn btn-ghost text-red-600" onClick={() => set("distribution", v.distribution.filter((_, j) => j !== i))}>
                          Remove
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <Field label="Executive summary" hint={MARKUP_HINT}>
          <textarea className="input" rows={10} value={v.summary} onChange={(e) => set("summary", e.target.value)} disabled={!canEdit} />
          {aiButton("executive_summary")}
        </Field>
        <Field label="Conclusion" hint={MARKUP_HINT}>
          <textarea className="input" rows={5} value={v.conclusion} onChange={(e) => set("conclusion", e.target.value)} disabled={!canEdit} />
          {aiButton("conclusion")}
        </Field>
      </div>
      {canEdit && (
        <div className="sticky bottom-0 z-10 -mx-1 flex items-center justify-end gap-3 border-t border-slate-200 bg-slate-50/95 px-1 py-3 backdrop-blur">
          {dirty && <span className="text-sm text-amber-700">Unsaved changes</span>}
          <button
            className="btn btn-primary"
            disabled={!dirty || busy !== null}
            onClick={async () => {
              if (await save()) toast.success("Report content saved");
            }}
          >
            {busy === "save" ? "Saving…" : "Save report content"}
          </button>
        </div>
      )}
    </div>
  );
}

// ---------------- Page ----------------
function ProjectView() {
  const { id } = useParams<{ id: string }>();
  const params = useSearchParams();
  const router = useRouter();
  const guard = useNavigationGuard();
  const [project, setProject] = useState<Project | null>(null);
  const [error, setError] = useState<string | null>(null);
  const requested = (TABS.some(([t]) => t === params.get("tab")) ? params.get("tab") : "findings") as Tab;
  const tabs = TABS.filter(([key]) => !project?.access.is_developer || key === "findings" || key === "details");
  const tab = tabs.some(([t]) => t === requested) ? requested : "findings";

  const load = useCallback(() => {
    api<Project>(`/projects/${id}`).then(setProject).catch((e) => setError(errorMessage(e)));
  }, [id]);

  useEffect(load, [load]);

  if (error) return <ErrorBox message={error} />;
  if (!project) return <Spinner />;

  const a = project.access;
  const myRole = a.role ? PROJECT_ROLE_LABEL[a.role] : a.is_pm ? "Project manager" : a.is_admin ? "Admin" : a.is_manager ? "Manager" : a.is_pentester ? "Pentester" : null;

  return (
    <div>
      <Breadcrumbs items={[{ label: "Projects", href: "/projects" }, { label: project.name }]} />
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-3">
            {project.name} <ProjectStatusBadge status={project.status} />
          </span>
        }
        subtitle={
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {[project.code, project.company?.name, project.business_unit, `${formatDate(project.start_date)} – ${formatDate(project.end_date)}`]
              .filter(Boolean)
              .join(" · ")}
            {project.project_manager && <span>· PM: {project.project_manager.name}</span>}
            {myRole && <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">You: {myRole}</span>}
          </span>
        }
      />
      <Tabs tabs={tabs} active={tab} onChange={(key) => void guard(() => router.replace(`/projects/${id}?tab=${key}`, { scroll: false }))} />
      <div role="tabpanel">
        {tab === "findings" && <FindingsTab project={project} />}
        {tab === "checklist" && <ChecklistTab projectId={project.id} />}
        {tab === "details" && <DetailsTab project={project} onSaved={setProject} />}
        {tab === "team" && <TeamTab project={project} onSaved={setProject} />}
        {tab === "report" && <ReportTab project={project} onSaved={setProject} />}
      </div>
    </div>
  );
}

export default function ProjectPage() {
  return (
    <Suspense fallback={<Spinner />}>
      <ProjectView />
    </Suspense>
  );
}
