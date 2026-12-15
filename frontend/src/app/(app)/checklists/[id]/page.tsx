"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { ControlDetails, SafetyBadge, bySection } from "@/components/ChecklistControl";
import { DeleteButton, EmptyState, ErrorBox, Field, LinesInput, Modal, PageHeader, SeverityBadge, Spinner, cleanLines } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { Checklist, ChecklistControl, ControlSafety, Template } from "@/lib/types";

type Draft = Omit<ChecklistControl, "templates" | "result"> & { templates: ChecklistControl["templates"] };

const BLANK: Draft = {
  id: "",
  section: "",
  title: "",
  category: "",
  objective: "",
  applies_when: "",
  preconditions: "",
  steps: "",
  pass_criteria: "",
  fail_criteria: "",
  evidence: "",
  safety: "active",
  ai: { mode: "manual", how: "" },
  tools: [],
  commands: [],
  references: [],
  template_ids: [],
  templates: [],
  reviewed: true,
};

function TemplatePicker({ value, onChange }: { value: Draft["templates"]; onChange: (v: Draft["templates"]) => void }) {
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<Template[]>([]);

  useEffect(() => {
    if (q.trim().length < 2) return;
    const t = setTimeout(() => {
      api<Template[]>(`/library?q=${encodeURIComponent(q)}`)
        .then((r) => setHits(r.slice(0, 8)))
        .catch(() => undefined);
    }, 200);
    return () => clearTimeout(t);
  }, [q]);

  return (
    <div className="space-y-2">
      {value.map((t) => (
        <div key={t.id} className="flex items-center gap-2 text-sm">
          <SeverityBadge severity={t.severity} />
          <span className="flex-1">{t.title}</span>
          <button type="button" className="btn btn-ghost text-xs" onClick={() => onChange(value.filter((x) => x.id !== t.id))}>
            Remove
          </button>
        </div>
      ))}
      <input className="input" placeholder="Search the findings library to link a template…" value={q} onChange={(e) => setQ(e.target.value)} />
      {q.trim().length >= 2 && hits.length > 0 && (
        <ul className="rounded border border-slate-200">
          {hits
            .filter((h) => !value.some((v) => v.id === h.id))
            .map((h) => (
              <li key={h.id}>
                <button
                  type="button"
                  className="flex w-full items-center gap-2 px-2 py-1 text-left text-sm hover:bg-slate-50"
                  onClick={() => {
                    onChange([...value, { id: h.id, title: h.title, severity: h.severity, ai_draft: !!h.ai_draft }]);
                    setQ("");
                    setHits([]);
                  }}
                >
                  <SeverityBadge severity={h.severity} />
                  {h.title}
                </button>
              </li>
            ))}
        </ul>
      )}
    </div>
  );
}

function ControlEditor({
  checklist,
  control,
  onClose,
  onSaved,
}: {
  checklist: Checklist;
  control: ChecklistControl | null;
  onClose: () => void;
  onSaved: (c: Checklist) => void;
}) {
  const [d, setD] = useState<Draft>(() => (control ? { ...BLANK, ...control } : { ...BLANK, section: checklist.sections[0] ?? "" }));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setD((p) => ({ ...p, [k]: v }));
  const text = (k: keyof Draft, label: string, rows = 2, hint?: string) => (
    <Field label={label} hint={hint}>
      <textarea className="input" rows={rows} value={d[k] as string} onChange={(e) => set(k, e.target.value as never)} />
    </Field>
  );

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const { templates, ...rest } = d;
    const body: Record<string, unknown> = {
      ...rest,
      tools: cleanLines(d.tools),
      commands: cleanLines(d.commands),
      references: cleanLines(d.references),
      template_ids: templates.map((t) => t.id),
    };
    try {
      if (control) {
        delete body.id;
        onSaved(await api<Checklist>(`/checklists/${checklist.id}/controls/${control.id}`, { method: "PUT", json: body }));
      } else {
        onSaved(await api<Checklist>(`/checklists/${checklist.id}/controls`, { json: body }));
      }
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Modal title={control ? `Edit ${control.id}` : "New control"} onClose={onClose} wide>
      <form onSubmit={save} className="space-y-4">
        <div className="grid gap-3 md:grid-cols-4">
          <Field label="ID" hint="e.g. WEB-AUTH-12">
            <input className="input font-mono" required disabled={!!control} value={d.id} onChange={(e) => set("id", e.target.value.toUpperCase())} />
          </Field>
          <Field label="Section" className="md:col-span-3">
            <input className="input" list="sections" required value={d.section} onChange={(e) => set("section", e.target.value)} />
            <datalist id="sections">
              {checklist.sections.map((s) => (
                <option key={s} value={s} />
              ))}
            </datalist>
          </Field>
        </div>
        <Field label="Title">
          <input className="input" required value={d.title} onChange={(e) => set("title", e.target.value)} />
        </Field>
        <Field label="Report category" hint="Used for the 'Controls assessed' table in the report">
          <input className="input" value={d.category} onChange={(e) => set("category", e.target.value)} />
        </Field>
        {text("objective", "Objective")}
        <div className="grid gap-3 md:grid-cols-2">
          {text("applies_when", "Applies when")}
          {text("preconditions", "Preconditions")}
        </div>
        {text("steps", "Steps", 6)}
        <div className="grid gap-3 md:grid-cols-2">
          {text("pass_criteria", "Pass when", 3)}
          {text("fail_criteria", "Fail when", 3)}
        </div>
        {text("evidence", "Evidence to capture")}
        <div className="grid gap-3 md:grid-cols-3">
          <Field label="Tools (one per line)">
            <LinesInput value={d.tools} onChange={(v) => set("tools", v)} />
          </Field>
          <Field label="Commands (one per line)" className="md:col-span-2">
            <LinesInput value={d.commands} onChange={(v) => set("commands", v)} />
          </Field>
        </div>
        <Field label="References (one per line, “Title – URL”)">
          <LinesInput value={d.references} onChange={(v) => set("references", v)} />
        </Field>
        <div className="grid gap-3 md:grid-cols-4">
          <Field label="Safety" hint="Passive = observe only">
            <select className="input" value={d.safety} onChange={(e) => set("safety", e.target.value as ControlSafety)}>
              <option value="passive">Passive</option>
              <option value="active">Active</option>
              <option value="intrusive">Intrusive</option>
            </select>
          </Field>
          <Field label="✨ AI agent mode" hint="Passive runs without asking">
            <select className="input" value={d.ai.mode} onChange={(e) => set("ai", { ...d.ai, mode: e.target.value as Draft["ai"]["mode"] })}>
              <option value="passive">Passive (automatic)</option>
              <option value="active">Active (needs approval)</option>
              <option value="manual">Manual only</option>
            </select>
          </Field>
          <Field label="✨ How the AI agent checks it" className="md:col-span-2">
            <textarea className="input" rows={3} value={d.ai.how} onChange={(e) => set("ai", { ...d.ai, how: e.target.value })} />
          </Field>
        </div>
        <Field label="Vulnerabilities raised when this control fails">
          <TemplatePicker value={d.templates} onChange={(v) => set("templates", v)} />
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={d.reviewed} onChange={(e) => set("reviewed", e.target.checked)} />
          Reviewed by the team
        </label>
        <ErrorBox message={error} />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export default function ChecklistPage() {
  const { id } = useParams<{ id: string }>();
  const [checklist, setChecklist] = useState<Checklist | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [unreviewedOnly, setUnreviewedOnly] = useState(false);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [editing, setEditing] = useState<ChecklistControl | "new" | null>(null);

  useEffect(() => {
    api<Checklist>(`/checklists/${id}`).then(setChecklist).catch((e) => setError(errorMessage(e)));
  }, [id]);

  const groups = useMemo(() => {
    if (!checklist) return [];
    const needle = q.trim().toLowerCase();
    const shown = checklist.controls.filter(
      (c) =>
        (!unreviewedOnly || !c.reviewed) &&
        (!needle || `${c.id} ${c.title} ${c.category} ${c.templates.map((t) => t.title).join(" ")}`.toLowerCase().includes(needle)),
    );
    return bySection(shown, checklist.sections);
  }, [checklist, q, unreviewedOnly]);

  if (error && !checklist) return <ErrorBox message={error} />;
  if (!checklist) return <Spinner />;
  const canEdit = !!checklist.can_edit;

  async function act(fn: () => Promise<Checklist>) {
    setError(null);
    try {
      setChecklist(await fn());
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  const toggle = (cid: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(cid)) next.delete(cid);
      else next.add(cid);
      return next;
    });

  return (
    <div>
      <PageHeader
        title={checklist.name}
        subtitle={
          <>
            <Link href="/checklists" className="hover:underline">
              Checklists
            </Link>{" "}
            · {checklist.control_count} controls{checklist.version && ` · v${checklist.version}`}
            {checklist.unreviewed > 0 && ` · ${checklist.unreviewed} not yet reviewed`}
          </>
        }
        actions={
          canEdit && (
            <>
              {checklist.builtin && (
                <DeleteButton
                  title="Restore built-in version"
                  className="btn btn-secondary"
                  confirmLabel="Restore"
                  message="Replace this checklist with the version shipped with PenRep? Your edits to its controls are lost; project results are kept."
                  onConfirm={async () => setChecklist(await api<Checklist>(`/checklists/${checklist.id}/restore`, { method: "POST" }))}
                >
                  Restore built-in
                </DeleteButton>
              )}
              <button className="btn btn-primary" onClick={() => setEditing("new")}>
                + New control
              </button>
            </>
          )
        }
      />
      {checklist.description && <p className="-mt-3 mb-4 text-sm text-slate-600">{checklist.description}</p>}
      <div className="card mb-4 flex flex-wrap items-center gap-3 p-4">
        <input className="input max-w-sm" placeholder="Search ID, title, category or vulnerability…" value={q} onChange={(e) => setQ(e.target.value)} />
        {checklist.unreviewed > 0 && (
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={unreviewedOnly} onChange={(e) => setUnreviewedOnly(e.target.checked)} />
            Not yet reviewed only
          </label>
        )}
      </div>
      <ErrorBox message={error} />
      {groups.length === 0 && <EmptyState>No controls match.</EmptyState>}
      <div className="space-y-5">
        {groups.map(([section, controls]) => (
          <div key={section} className="card overflow-hidden">
            <div className="border-b border-slate-200 bg-slate-50 px-4 py-2 text-sm font-semibold">
              {section} <span className="font-normal text-slate-500">({controls.length})</span>
            </div>
            <ul className="divide-y divide-slate-100">
              {controls.map((c) => (
                <li key={c.id} className="px-4 py-2">
                  <div className="flex items-center gap-3">
                    <button className="flex flex-1 items-center gap-3 text-left" onClick={() => toggle(c.id)}>
                      <span className="text-slate-400">{open.has(c.id) ? "▾" : "▸"}</span>
                      <span className="w-28 shrink-0 font-mono text-xs text-slate-500">{c.id}</span>
                      <span className="flex-1 text-sm font-medium">{c.title}</span>
                    </button>
                    <SafetyBadge safety={c.safety} />
                    {!c.reviewed && <span className="rounded bg-amber-50 px-1.5 text-[11px] text-amber-700 ring-1 ring-amber-200">unreviewed</span>}
                    {canEdit && (
                      <>
                        {!c.reviewed && (
                          <button
                            className="btn btn-ghost text-xs"
                            onClick={() => act(() => api<Checklist>(`/checklists/${checklist.id}/controls/${c.id}`, { method: "PUT", json: { reviewed: true } }))}
                          >
                            Mark reviewed
                          </button>
                        )}
                        <button className="btn btn-ghost text-xs" onClick={() => setEditing(c)}>
                          Edit
                        </button>
                        <DeleteButton
                          title="Delete control"
                          message={
                            <>
                              Delete control <b>{c.id}</b>? Its results are removed from every project.
                            </>
                          }
                          onConfirm={async () => {
                            await api(`/checklists/${checklist.id}/controls/${c.id}`, { method: "DELETE" });
                            setChecklist(await api<Checklist>(`/checklists/${checklist.id}`));
                          }}
                        />
                      </>
                    )}
                  </div>
                  {open.has(c.id) && (
                    <div className="mb-2 ml-8 mt-3">
                      <ControlDetails control={c} />
                    </div>
                  )}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      {editing && (
        <ControlEditor
          checklist={checklist}
          control={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(c) => {
            setChecklist(c);
            setEditing(null);
          }}
        />
      )}
    </div>
  );
}
