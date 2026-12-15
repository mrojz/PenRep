"use client";

import { Plus } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { CvssCalculator } from "@/components/CvssCalculator";
import { useToast } from "@/components/feedback";
import { DeleteButton, EmptyState, ErrorBox, Field, LinesInput, Modal, PageHeader, SeverityBadge, Spinner, cleanLines } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { MARKUP_HINT, SEVERITIES, SEVERITY_LABEL } from "@/lib/constants";
import type { Severity, Template } from "@/lib/types";

type FormValues = {
  title: string;
  category: string;
  severity: Severity;
  cvss_vector: string | null;
  description: string;
  impact: string;
  recommendation: string;
  references: string[];
  tags: string[];
};

const EMPTY: FormValues = {
  title: "",
  category: "",
  severity: "medium",
  cvss_vector: null,
  description: "",
  impact: "",
  recommendation: "",
  references: [],
  tags: [],
};

function toForm(t: Template): FormValues {
  return {
    title: t.title,
    category: t.category ?? "",
    severity: t.severity,
    cvss_vector: t.cvss_vector ?? null,
    description: t.description ?? "",
    impact: t.impact ?? "",
    recommendation: t.recommendation ?? "",
    references: t.references ?? [],
    tags: t.tags ?? [],
  };
}

function TemplateModal({ template, onClose, onSaved }: { template: Template | null; onClose: () => void; onSaved: () => void }) {
  const [v, setV] = useState<FormValues>(template ? toForm(template) : EMPTY);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const readOnly = !!template && !template.can_edit;
  const set = <K extends keyof FormValues>(k: K, value: FormValues[K]) => setV({ ...v, [k]: value });

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const json = {
      ...v,
      title: v.title.trim(),
      category: v.category.trim() || null,
      cvss_vector: v.cvss_vector?.trim() || null,
      references: cleanLines(v.references),
      tags: cleanLines(v.tags),
      ...(template?.ai_draft ? { ai_draft: false } : {}),
    };
    try {
      await api(template ? `/library/${template.id}` : "/library", { method: template ? "PUT" : "POST", json });
      onSaved();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Modal title={template ? (readOnly ? "View template" : "Edit template") : "New template"} onClose={onClose} wide>
      <form onSubmit={submit} className="space-y-4">
        <ErrorBox message={error} />
        {readOnly && <p className="text-sm text-slate-500">Only the author ({template?.created_by_name || "unknown"}) or an admin can edit this template.</p>}
        {template?.ai_draft && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-800">
            ✨ AI wrote this template from Burp Suite traffic.{" "}
            {readOnly ? "The author or an admin needs to review it." : "Check the text, then save to mark it as reviewed."}
          </p>
        )}
        <div className="grid gap-4 sm:grid-cols-[2fr_1fr_1fr]">
          <Field label="Title *">
            <input className="input" required maxLength={300} value={v.title} onChange={(e) => set("title", e.target.value)} disabled={readOnly} />
          </Field>
          <Field label="Category">
            <input className="input" maxLength={120} value={v.category} onChange={(e) => set("category", e.target.value)} disabled={readOnly} />
          </Field>
          <Field label="Default severity">
            <select className="input" value={v.severity} onChange={(e) => set("severity", e.target.value as Severity)} disabled={readOnly}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {SEVERITY_LABEL[s]}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <CvssCalculator
          vector={v.cvss_vector}
          disabled={readOnly}
          onChange={(vector, suggested) => setV({ ...v, cvss_vector: vector, severity: suggested ?? v.severity })}
        />
        {(
          [
            ["description", "Description", 5],
            ["impact", "Impact", 4],
            ["recommendation", "Recommendation", 5],
          ] as const
        ).map(([k, label, rows]) => (
          <Field key={k} label={label} hint={MARKUP_HINT}>
            <textarea className="input" rows={rows} value={v[k]} onChange={(e) => set(k, e.target.value)} disabled={readOnly} />
          </Field>
        ))}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="References" hint="One per line">
            <LinesInput value={v.references} onChange={(x) => set("references", x)} disabled={readOnly} />
          </Field>
          <Field label="Tags" hint="One per line (used for search)">
            <LinesInput value={v.tags} onChange={(x) => set("tags", x)} disabled={readOnly} />
          </Field>
        </div>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            {readOnly ? "Close" : "Cancel"}
          </button>
          {!readOnly && (
            <button className="btn btn-primary" disabled={busy}>
              {busy ? "Saving…" : template?.ai_draft ? "Save & mark reviewed" : "Save template"}
            </button>
          )}
        </div>
      </form>
    </Modal>
  );
}

export default function LibraryPage() {
  return (
    <Suspense fallback={<Spinner />}>
      <LibraryView />
    </Suspense>
  );
}

function LibraryView() {
  const toast = useToast();
  const initialQ = useSearchParams().get("q") ?? "";
  const [items, setItems] = useState<Template[] | null>(null);
  const [categories, setCategories] = useState<string[]>([]);
  const [q, setQ] = useState(initialQ);
  const [category, setCategory] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<Template | "new" | null>(null);
  const [reload, setReload] = useState(0);
  const [draftsOnly, setDraftsOnly] = useState(false);
  const shown = items && draftsOnly && items.some((t) => t.ai_draft) ? items.filter((t) => t.ai_draft) : items;

  useEffect(() => {
    api<string[]>("/library/categories").then(setCategories).catch(() => undefined);
  }, [reload]);

  useEffect(() => {
    const t = setTimeout(() => {
      const qs = new URLSearchParams();
      if (q) qs.set("q", q);
      if (category) qs.set("category", category);
      api<Template[]>(`/library?${qs}`)
        .then(setItems)
        .catch((e) => setError(errorMessage(e)));
    }, 200);
    return () => clearTimeout(t);
  }, [q, category, reload]);

  async function remove(t: Template) {
    await api(`/library/${t.id}`, { method: "DELETE" });
    toast.success(`Template “${t.title}” deleted`);
    setReload((n) => n + 1);
  }

  return (
    <div>
      <PageHeader
        title="Findings library"
        subtitle="Reusable finding templates shared by the team"
        actions={
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            <Plus className="h-4 w-4" aria-hidden /> New template
          </button>
        }
      />
      <div className="card mb-4 flex flex-wrap gap-3 p-4">
        <input className="input max-w-sm" placeholder="Search title, tag or category…" value={q} onChange={(e) => setQ(e.target.value)} />
        <select className="input max-w-[220px]" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        {items?.some((t) => t.ai_draft) && (
          <label className="flex items-center gap-2 text-sm text-slate-600">
            <input type="checkbox" checked={draftsOnly} onChange={(e) => setDraftsOnly(e.target.checked)} />
            Needs review only ({items.filter((t) => t.ai_draft).length})
          </label>
        )}
      </div>
      <ErrorBox message={error} />
      {!items && !error && <Spinner />}
      {items?.length === 0 && <EmptyState>No templates yet. Create one, or use “Save to library” on any finding.</EmptyState>}
      {items && items.length > 0 && (
        <div className="card overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                <th>Title</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Author</th>
                <th className="w-40" />
              </tr>
            </thead>
            <tbody>
              {(shown ?? []).map((t) => (
                <tr key={t.id} className="row-link" onClick={(e) => !(e.target as Element).closest("a, button, input") && setEditing(t)}>
                  <td>
                    <button className="text-left font-medium hover:underline" onClick={() => setEditing(t)}>
                      {t.title}
                    </button>
                    {t.ai_draft && (
                      <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">✨ AI draft – needs review</span>
                    )}
                    {t.tags && t.tags.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {t.tags.map((tag) => (
                          <span key={tag} className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
                            {tag}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="text-sm">{t.category || "—"}</td>
                  <td>
                    <SeverityBadge severity={t.severity} score={t.cvss_score} />
                  </td>
                  <td className="text-xs text-slate-500">{t.created_by_name || "—"}</td>
                  <td className="text-right">
                    <div className="flex items-center justify-end gap-1">
                      <button className="btn btn-ghost" onClick={() => setEditing(t)}>
                        {t.can_edit ? "Edit" : "View"}
                      </button>
                      {t.can_edit && (
                        <DeleteButton title="Delete template" message={<>Delete the template “{t.title}”? Findings already created from it are not affected.</>} onConfirm={() => remove(t)} />
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <TemplateModal
          template={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            setReload((n) => n + 1);
          }}
        />
      )}
    </div>
  );
}
