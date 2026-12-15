"use client";

import { ChevronDown, ChevronRight, StickyNote, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { CONTROL_STATUS_LABEL, CONTROL_STATUS_STYLE, ControlDetails, SafetyBadge, bySection } from "@/components/ChecklistControl";
import { useToast } from "@/components/feedback";
import { EmptyState, ErrorBox, FindingStatusBadge, Spinner, formatDate } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { Checklist, ChecklistControl, ControlStatus, LinkedFinding, ProjectChecklists } from "@/lib/types";

const MARKS: ControlStatus[] = ["pass", "fail", "na"];
type Filter = "all" | "todo" | "fail" | "related";
type MarkItem = { control_id: string; status?: ControlStatus; note?: string; finding_ids?: string[] };

function Progress({ controls }: { controls: ChecklistControl[] }) {
  const count = (s: ControlStatus) => controls.filter((c) => (c.result?.status ?? "not_tested") === s).length;
  const total = controls.length || 1;
  const pass = count("pass");
  const fail = count("fail");
  const na = count("na");
  const done = pass + fail + na;
  return (
    <div className="flex items-center gap-3 text-xs text-slate-600">
      <div className="flex h-2 w-40 overflow-hidden rounded bg-slate-200">
        <div className="bg-green-600" style={{ width: `${(pass / total) * 100}%` }} />
        <div className="bg-red-600" style={{ width: `${(fail / total) * 100}%` }} />
        <div className="bg-slate-500" style={{ width: `${(na / total) * 100}%` }} />
      </div>
      <span>
        {done}/{controls.length} tested · <span className="text-green-700">{pass} pass</span> ·{" "}
        <span className="text-red-700">{fail} fail</span> · {na} N/A
      </span>
    </div>
  );
}

function Picker({
  projectId,
  data,
  onSaved,
  onCancel,
}: {
  projectId: string;
  data: ProjectChecklists;
  onSaved: (d: ProjectChecklists) => void;
  onCancel?: () => void;
}) {
  const [picked, setPicked] = useState<string[]>(data.checklist_ids);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      onSaved(await api<ProjectChecklists>(`/projects/${projectId}/checklists`, { method: "PUT", json: { checklist_ids: picked } }));
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  }

  return (
    <div className="card mb-4 space-y-3 p-4">
      <div className="text-sm font-semibold">Checklists used by this project</div>
      <div className="grid gap-2 md:grid-cols-2">
        {data.available.map((c) => (
          <label key={c.id} className="flex items-start gap-2 rounded border border-slate-200 p-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={picked.includes(c.id)}
              onChange={(e) => setPicked((p) => (e.target.checked ? [...p, c.id] : p.filter((x) => x !== c.id)))}
            />
            <span>
              <span className="font-medium">{c.name}</span> <span className="text-xs text-slate-500">({c.control_count} controls)</span>
              <span className="block text-xs text-slate-500">{c.description}</span>
            </span>
          </label>
        ))}
      </div>
      <p className="text-xs text-slate-500">Unticking a checklist hides it; results already recorded are kept and come back if you tick it again.</p>
      <ErrorBox message={error} />
      <div className="flex justify-end gap-2">
        {onCancel && (
          <button className="btn btn-secondary" onClick={onCancel}>
            Cancel
          </button>
        )}
        <button className="btn btn-primary" disabled={busy} onClick={save}>
          {busy ? "Saving…" : "Save"}
        </button>
      </div>
    </div>
  );
}

/** Findings behind a failed control: linked ones, raise from a template, or link an existing one. */
function FailLinks({
  control,
  canTest,
  projectFindings,
  raiseHref,
  onLink,
}: {
  control: ChecklistControl;
  canTest: boolean;
  projectFindings: LinkedFinding[];
  raiseHref: (templateId: string) => string;
  onLink: (ids: string[]) => void;
}) {
  const linked = control.result?.findings ?? [];
  const ids = linked.map((f) => f.id);
  const others = projectFindings.filter((f) => !ids.includes(f.id));
  return (
    <div className="ml-8 mt-2 space-y-1.5 text-xs">
      {linked.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-500">{control.result?.auto ? "Failed automatically by:" : "Findings:"}</span>
          {linked.map((f) => (
            <span key={f.id} className="inline-flex items-center gap-1 rounded bg-white px-1.5 py-0.5 ring-1 ring-slate-300">
              <Link href={`/findings/${f.id}`} className="hover:underline">
                <span className="font-mono">{f.ref}</span> {f.title}
              </Link>
              <FindingStatusBadge status={f.status} />
              {canTest && (
                <button title="Unlink" aria-label={`Unlink ${f.ref}`} className="px-0.5 text-slate-400 hover:text-red-600" onClick={() => onLink(ids.filter((x) => x !== f.id))}>
                  <X className="h-3.5 w-3.5" aria-hidden />
                </button>
              )}
            </span>
          ))}
        </div>
      )}
      {canTest && (
        <div className="flex flex-wrap items-center gap-2">
          {control.templates.length > 0 && <span className="text-slate-500">Raise:</span>}
          {control.templates.map((t) => (
            <Link key={t.id} href={raiseHref(t.id)} className="rounded bg-red-50 px-2 py-0.5 text-red-700 ring-1 ring-red-200 hover:bg-red-100">
              + {t.title}
            </Link>
          ))}
          {others.length > 0 && (
            <select
              className="rounded border border-slate-300 bg-white px-1 py-0.5 text-xs"
              value=""
              onChange={(e) => e.target.value && onLink([...ids, e.target.value])}
            >
              <option value="">Link existing finding…</option>
              {others.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.ref} – {f.title}
                </option>
              ))}
            </select>
          )}
        </div>
      )}
    </div>
  );
}

export function ChecklistTab({ projectId }: { projectId: string }) {
  const [data, setData] = useState<ProjectChecklists | null>(null);
  const toast = useToast();
  const [error, setError] = useState<string | null>(null);
  const [active, setActive] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [picking, setPicking] = useState(false);

  useEffect(() => {
    api<ProjectChecklists>(`/projects/${projectId}/checklists`).then(setData).catch((e) => setError(errorMessage(e)));
  }, [projectId]);

  const checklist: Checklist | undefined = data?.checklists.find((c) => c.id === active) ?? data?.checklists[0];

  const groups = useMemo(() => {
    if (!checklist) return [];
    const needle = q.trim().toLowerCase();
    const shown = checklist.controls.filter((c) => {
      const s = c.result?.status ?? "not_tested";
      if (filter === "todo" && s !== "not_tested") return false;
      if (filter === "fail" && s !== "fail") return false;
      if (filter === "related" && !c.suggested_findings?.length) return false;
      return !needle || `${c.id} ${c.title} ${c.category}`.toLowerCase().includes(needle);
    });
    return bySection(shown, checklist.sections);
  }, [checklist, filter, q]);

  if (error && !data) return <ErrorBox message={error} />;
  if (!data) return <Spinner />;
  const canTest = data.can_test;

  async function mark(cl: Checklist, items: MarkItem[]): Promise<boolean> {
    if (!data || items.length === 0) return false;
    setError(null);
    const prev = data;
    const byId = new Map(items.map((i) => [i.control_id, i]));
    const brief = new Map(data.findings.map((f) => [f.id, f]));
    const controls = cl.controls.map((ctl) => {
      const i = byId.get(ctl.id);
      if (!i) return ctl;
      const r = ctl.result ?? { status: "not_tested" as ControlStatus, note: "" };
      const status = i.status ?? r.status;
      let findings = r.findings ?? [];
      if (i.finding_ids) findings = i.finding_ids.map((f) => brief.get(f)!).filter(Boolean);
      else if (i.status && i.status !== "fail") findings = [];
      return { ...ctl, result: { ...r, status, note: i.note ?? r.note, findings, auto: i.status ? false : r.auto } };
    });
    // findings linked anywhere in the checklist are no longer suggested on its other controls
    const linked = new Set(controls.flatMap((c) => (c.result?.findings ?? []).map((f) => f.id)));
    const patched = controls.map((c) =>
      c.suggested_findings?.some((f) => linked.has(f.id)) ? { ...c, suggested_findings: c.suggested_findings.filter((f) => !linked.has(f.id)) } : c,
    );
    setData({ ...data, suggested: false, checklists: data.checklists.map((c) => (c.id === cl.id ? { ...c, controls: patched } : c)) });
    try {
      await api(`/projects/${projectId}/checklist-results`, {
        method: "PUT",
        json: { items: items.map((i) => ({ checklist_id: cl.id, ...i })) },
      });
      return true;
    } catch (e) {
      setData(prev);
      setError(errorMessage(e));
      return false;
    }
  }

  const toggle = (cid: string) =>
    setOpen((p) => {
      const n = new Set(p);
      if (n.has(cid)) n.delete(cid);
      else n.add(cid);
      return n;
    });

  return (
    <div>
      {(picking || (data.checklists.length === 0 && canTest)) && (
        <Picker
          projectId={projectId}
          data={data}
          onSaved={(d) => {
            setData(d);
            setPicking(false);
          }}
          onCancel={data.checklists.length > 0 ? () => setPicking(false) : undefined}
        />
      )}
      {data.checklists.length === 0 && !canTest && <EmptyState>No checklists have been chosen for this project.</EmptyState>}
      {data.checklists.length > 0 && (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            {data.checklists.map((c) => (
              <button
                key={c.id}
                onClick={() => setActive(c.id)}
                className={`rounded-full px-3 py-1 text-sm ring-1 ring-inset ${
                  c.id === checklist?.id ? "bg-slate-900 text-white ring-slate-900" : "bg-white text-slate-700 ring-slate-300 hover:bg-slate-50"
                }`}
              >
                {c.name}
              </button>
            ))}
            {canTest && !picking && (
              <button className="btn btn-ghost text-sm" onClick={() => setPicking(true)}>
                Change checklists…
              </button>
            )}
          </div>
          {data.suggested && (
            <div className="mb-3 rounded border border-blue-200 bg-blue-50 px-3 py-2 text-xs text-blue-800">
              Suggested from the project type and its findings. They are kept once you mark the first control.
            </div>
          )}
          {checklist && (
            <>
              <div className="card mb-4 flex flex-wrap items-center justify-between gap-3 p-4">
                <Progress controls={checklist.controls} />
                <div className="flex flex-wrap items-center gap-2">
                  <input className="input w-56" placeholder="Search controls…" value={q} onChange={(e) => setQ(e.target.value)} />
                  <select className="input w-40" value={filter} onChange={(e) => setFilter(e.target.value as Filter)}>
                    <option value="all">All controls</option>
                    <option value="todo">Not tested</option>
                    <option value="fail">Failed</option>
                    <option value="related">Possibly related findings</option>
                  </select>
                </div>
              </div>
              <ErrorBox message={error} />
              {groups.length === 0 && <EmptyState>No controls match.</EmptyState>}
              <div className="space-y-4">
                {groups.map(([section, controls]) => {
                  const untested = controls.filter((c) => (c.result?.status ?? "not_tested") === "not_tested");
                  return (
                    <div key={section} className="card overflow-hidden">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2">
                        <span className="text-sm font-semibold">
                          {section} <span className="font-normal text-slate-500">({controls.length})</span>
                        </span>
                        {canTest && untested.length > 0 && (
                          <span className="flex items-center gap-1 text-xs text-slate-500">
                            Mark {untested.length} untested as
                            {(["pass", "na"] as ControlStatus[]).map((s) => (
                              <button
                                key={s}
                                className="rounded px-1.5 py-0.5 ring-1 ring-inset ring-slate-300 hover:bg-white"
                                onClick={() => mark(checklist, untested.map((c) => ({ control_id: c.id, status: s })))}
                              >
                                {CONTROL_STATUS_LABEL[s]}
                              </button>
                            ))}
                          </span>
                        )}
                      </div>
                      <ul className="divide-y divide-slate-100">
                        {controls.map((c) => {
                          const status = c.result?.status ?? "not_tested";
                          const noteKey = `${checklist.id}:${c.id}`;
                          const note = notes[noteKey] ?? c.result?.note ?? "";
                          return (
                            <li key={c.id} className="px-4 py-2">
                              <div className="flex flex-wrap items-center gap-3">
                                <button className="flex min-w-0 flex-1 items-center gap-3 text-left" aria-expanded={open.has(c.id)} onClick={() => toggle(c.id)}>
                                  {open.has(c.id) ? <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" aria-hidden /> : <ChevronRight className="h-4 w-4 shrink-0 text-slate-400" aria-hidden />}
                                  <span className="w-28 shrink-0 font-mono text-xs text-slate-500">{c.id}</span>
                                  <span className="flex-1 text-sm">
                                    {c.title}
                                    {c.result?.note && !open.has(c.id) && <span className="ml-2 inline-flex items-center gap-1 text-xs text-slate-400"><StickyNote className="h-3 w-3" aria-hidden /> {c.result.note.slice(0, 60)}</span>}
                                  </span>
                                </button>
                                <SafetyBadge safety={c.safety} />
                                <div className="flex gap-1" role="group" aria-label={`Result for ${c.id}`}>
                                  {MARKS.map((s) => (
                                    <button
                                      key={s}
                                      aria-pressed={status === s}
                                      disabled={!canTest}
                                      onClick={() => mark(checklist, [{ control_id: c.id, status: status === s ? "not_tested" : s }])}
                                      className={`w-12 rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset disabled:cursor-default ${
                                        status === s ? CONTROL_STATUS_STYLE[s] : CONTROL_STATUS_STYLE.not_tested
                                      } ${canTest && status !== s ? "hover:bg-slate-100" : ""}`}
                                      title={status === s ? "Click again to reset to Not tested" : undefined}
                                    >
                                      {CONTROL_STATUS_LABEL[s]}
                                    </button>
                                  ))}
                                </div>
                              </div>
                              {status === "fail" && (
                                <FailLinks
                                  control={c}
                                  canTest={canTest}
                                  projectFindings={data.findings}
                                  raiseHref={(templateId) =>
                                    `/projects/${projectId}/findings/new?${new URLSearchParams({
                                      template: templateId,
                                      category: c.category,
                                      asset_type: checklist.asset_type,
                                      checklist_id: checklist.id,
                                      control_id: c.id,
                                    })}`
                                  }
                                  onLink={(ids) => mark(checklist, [{ control_id: c.id, finding_ids: ids }])}
                                />
                              )}
                              {canTest && (c.suggested_findings?.length ?? 0) > 0 && (
                                <div className="ml-8 mt-2 flex flex-wrap items-center gap-2 text-xs">
                                  <span className="text-slate-500">Possibly related:</span>
                                  {c.suggested_findings!.map((f) => (
                                    <button
                                      key={f.id}
                                      title="Link this finding and mark the control as failed"
                                      className="rounded bg-amber-50 px-2 py-0.5 text-amber-800 ring-1 ring-amber-200 hover:bg-amber-100"
                                      onClick={() =>
                                        mark(checklist, [
                                          {
                                            control_id: c.id,
                                            status: "fail",
                                            finding_ids: [...(status === "fail" ? (c.result?.findings ?? []).map((x) => x.id) : []), f.id],
                                          },
                                        ])
                                      }
                                    >
                                      {f.ref} {f.title} → link &amp; fail
                                    </button>
                                  ))}
                                </div>
                              )}
                              {open.has(c.id) && (
                                <div className="mb-2 ml-8 mt-3 space-y-3">
                                  <div>
                                    <div className="text-xs font-semibold text-slate-600">Tester note</div>
                                    <textarea
                                      className="input mt-1"
                                      rows={2}
                                      disabled={!canTest}
                                      placeholder="What you tested, where, and what you saw"
                                      value={note}
                                      onChange={(e) => setNotes((n) => ({ ...n, [noteKey]: e.target.value }))}
                                      onBlur={async () => {
                                        if (note !== (c.result?.note ?? "") && (await mark(checklist, [{ control_id: c.id, note }]))) toast.success(`Note saved for ${c.id}`);
                                      }}
                                    />
                                    {c.result?.updated_by_name && (
                                      <div className="mt-1 text-xs text-slate-400">
                                        Last updated by {c.result.updated_by_name} {c.result.updated_at && `on ${formatDate(c.result.updated_at)}`}
                                      </div>
                                    )}
                                  </div>
                                  <ControlDetails control={c} />
                                </div>
                              )}
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
