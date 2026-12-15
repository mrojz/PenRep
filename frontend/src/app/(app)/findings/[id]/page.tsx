"use client";

import { BookOpen, CheckCircle2, Pencil, Plus, Trash2, X } from "lucide-react";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { EvidencePanel } from "@/components/EvidencePanel";
import { FindingForm, findingPayload, findingToForm, type FindingFormValues } from "@/components/FindingForm";
import { ImageEditor } from "@/components/ImageEditor";
import { SavedRequestsPanel } from "@/components/SavedRequestsPanel";
import { WebRetestButton } from "@/components/WebRetest";
import { useConfirm, useToast, useUnsavedChanges } from "@/components/feedback";
import { Breadcrumbs, DeleteButton, DueDate, ErrorBox, Field, FindingStatusBadge, Markup, PageHeader, SeverityBadge, Spinner, formatDate } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { ASSET_TYPE_LABEL } from "@/lib/constants";
import type { Finding, Retest } from "@/lib/types";

const RETEST_LABEL: Record<Retest["result"], string> = {
  fixed: "Fixed",
  not_fixed: "Not fixed",
  partially_fixed: "Partially fixed",
};
const POC_HEADING: Record<Retest["result"], string> = {
  fixed: "PoC Fixed",
  not_fixed: "PoC Not Fixed",
  partially_fixed: "PoC Partially Fixed",
};
const RETEST_STYLE: Record<Retest["result"], string> = {
  fixed: "bg-green-100 text-green-800",
  not_fixed: "bg-red-100 text-red-800",
  partially_fixed: "bg-amber-100 text-amber-800",
};

function today() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

interface RetestDraft {
  date: string;
  result: Retest["result"];
  poc: string;
  notes: string;
}

/** Screenshots picked, dropped or pasted before the retest exists; uploaded right after it is created. */
function StagedImages({ files, onChange }: { files: File[]; onChange: (f: File[]) => void }) {
  const [over, setOver] = useState(false);
  const [editing, setEditing] = useState<number | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const urls = useMemo(() => files.map((f) => URL.createObjectURL(f)), [files]);
  useEffect(() => () => urls.forEach((u) => URL.revokeObjectURL(u)), [urls]);
  const add = (list: File[]) => {
    const images = list.filter((f) => f.type.startsWith("image/"));
    if (images.length) onChange([...files, ...images]);
  };

  return (
    <div>
      <span className="label">PoC screenshots *</span>
      <div
        tabIndex={0}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          add(Array.from(e.dataTransfer.files));
        }}
        onPaste={(e) => {
          const images = Array.from(e.clipboardData.files).filter((f) => f.type.startsWith("image/"));
          if (images.length) {
            e.preventDefault();
            add(images);
          }
        }}
        className={`rounded-md border-2 border-dashed bg-white p-3 text-center text-xs text-slate-500 outline-none transition focus:border-brand-500 focus:bg-brand-50/50 ${
          over ? "border-brand-500 bg-brand-50" : "border-slate-300"
        }`}
      >
        Drop screenshots here, or click this box and <b>paste (Ctrl+V)</b> —{" "}
        <button type="button" className="text-brand-700 hover:underline" onClick={() => input.current?.click()}>
          choose files
        </button>
        <input
          ref={input}
          type="file"
          accept="image/png,image/jpeg,image/gif,image/webp,image/bmp"
          multiple
          hidden
          onChange={(e) => {
            add(Array.from(e.target.files ?? []));
            e.target.value = "";
          }}
        />
      </div>
      {files.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-2">
          {files.map((f, i) => (
            <div key={urls[i]} className="group relative">
              <button type="button" title="Edit image (redact, blur, crop)" onClick={() => setEditing(i)} className="block">
                <img src={urls[i]} alt={f.name} className="h-20 w-28 rounded border border-slate-200 object-cover group-hover:border-brand-500" />
                <span className="absolute inset-x-0 bottom-0 flex items-center justify-center gap-1 rounded-b bg-slate-900/70 py-0.5 text-[10px] text-white">
                  <Pencil className="h-3 w-3" aria-hidden /> Edit
                </span>
              </button>
              <button
                type="button"
                title="Remove"
                aria-label="Remove screenshot"
                className="absolute -right-1.5 -top-1.5 flex h-5 w-5 items-center justify-center rounded-full bg-slate-700 text-white hover:bg-red-600"
                onClick={() => onChange(files.filter((_, k) => k !== i))}
              >
                <X className="h-3 w-3" aria-hidden />
              </button>
            </div>
          ))}
        </div>
      )}
      {editing !== null && urls[editing] && (
        <ImageEditor
          src={urls[editing]}
          onClose={() => setEditing(null)}
          onSave={async (blob) => {
            const name = (files[editing].name || "pasted").replace(/\.[^.]+$/, "") + ".png";
            onChange(files.map((f, k) => (k === editing ? new File([blob], name, { type: blob.type || "image/png" }) : f)));
            setEditing(null);
          }}
        />
      )}
    </div>
  );
}

function RetestFields({ draft, onChange }: { draft: RetestDraft; onChange: (d: RetestDraft) => void }) {
  const heading = POC_HEADING[draft.result];
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Retest date">
          <input type="date" className="input" required value={draft.date} onChange={(e) => onChange({ ...draft, date: e.target.value })} />
        </Field>
        <Field label="Result">
          <select className="input" value={draft.result} onChange={(e) => onChange({ ...draft, result: e.target.value as Retest["result"] })}>
            {Object.entries(RETEST_LABEL).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <p className="text-xs text-slate-500">
        PoC screenshots are rendered in the report as “{heading}”, right after Detailed Steps.
      </p>
      <Field label="Notes / justification" hint="Optional. For unresolved findings this is used as the justification in the report.">
        <textarea className="input" rows={2} maxLength={20000} value={draft.notes} onChange={(e) => onChange({ ...draft, notes: e.target.value })} />
      </Field>
    </>
  );
}

function RetestCard({
  finding,
  retest,
  canEdit,
  onChange,
}: {
  finding: Finding;
  retest: Retest;
  canEdit: boolean;
  onChange: (f: Finding) => void;
}) {
  const confirm = useConfirm();
  const [editing, setEditing] = useState<RetestDraft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!editing) return;
    setBusy(true);
    setError(null);
    try {
      onChange(await api<Finding>(`/findings/${finding.id}/retests/${retest.id}`, { method: "PUT", json: editing }));
      setEditing(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    const ok = await confirm({
      title: "Delete retest?",
      message: "The retest and its PoC screenshots are deleted. The finding status is not changed.",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    try {
      onChange(await api<Finding>(`/findings/${finding.id}/retests/${retest.id}`, { method: "DELETE" }));
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="rounded-md border border-slate-200 text-sm">
      <div className="flex items-center justify-between gap-2 border-b border-slate-100 bg-slate-50 px-3 py-2">
        <span className="flex items-center gap-2">
          <span className={`rounded px-2 py-0.5 text-xs font-semibold ${RETEST_STYLE[retest.result]}`}>{RETEST_LABEL[retest.result]}</span>
          <span className="text-slate-600">
            {formatDate(retest.date)} · {retest.tester_name}
            {retest.by_developer && (
              <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-800" title="Run by a developer; a tester confirms the fix">
                by developer
              </span>
            )}
          </span>
        </span>
        {canEdit && !editing && (
          <span className="flex gap-1">
            <button
              type="button"
              className="btn btn-ghost px-2 py-1 text-xs"
              onClick={() => setEditing({ date: retest.date, result: retest.result, poc: retest.poc ?? "", notes: retest.notes ?? "" })}
            >
              <Pencil className="h-3.5 w-3.5" aria-hidden /> Edit
            </button>
            <button type="button" className="btn btn-ghost px-2 py-1 text-xs text-red-600" onClick={remove}>
              <Trash2 className="h-3.5 w-3.5" aria-hidden /> Delete
            </button>
          </span>
        )}
      </div>
      <div className="space-y-3 p-3">
        <ErrorBox message={error} />
        {editing ? (
          <form onSubmit={save} className="space-y-3">
            <RetestFields draft={editing} onChange={setEditing} />
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-secondary" onClick={() => setEditing(null)}>
                Cancel
              </button>
              <button className="btn btn-primary" disabled={busy}>
                {busy ? "Saving…" : "Save retest"}
              </button>
            </div>
          </form>
        ) : (
          <>
            {retest.poc && (
              <div>
                <div className="mb-1 text-xs font-medium text-slate-500">Proof of concept</div>
                <p className="whitespace-pre-wrap text-slate-800">{retest.poc}</p>
              </div>
            )}
            {retest.notes && (
              <div>
                <div className="mb-1 text-xs font-medium text-slate-500">Notes / justification</div>
                <p className="whitespace-pre-wrap text-slate-700">{retest.notes}</p>
              </div>
            )}
          </>
        )}
        <EvidencePanel findingId={finding.id} retestId={retest.id} canEdit={canEdit} />
      </div>
    </div>
  );
}

function RetestPanel({ finding, canEdit, onChange }: { finding: Finding; canEdit: boolean; onChange: (f: Finding) => void }) {
  const blank = (): RetestDraft => ({ date: today(), result: "fixed", poc: "", notes: "" });
  const [draft, setDraft] = useState<RetestDraft>(blank);
  const [files, setFiles] = useState<File[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const created = await api<Finding & { new_retest_id: string }>(`/findings/${finding.id}/retests`, { method: "POST", json: draft });
      const failed: string[] = [];
      for (const file of files) {
        try {
          const form = new FormData();
          form.append("file", file, file.name || "pasted.png");
          form.append("caption", "");
          form.append("retest_id", created.new_retest_id);
          await api(`/findings/${finding.id}/evidence/image`, { form });
        } catch (err) {
          failed.push(`${file.name || "image"}: ${errorMessage(err)}`);
        }
      }
      onChange(created);
      setDraft(blank());
      setFiles([]);
      setOpen(false);
      if (failed.length) setError(`Retest saved, but some screenshots failed to upload — ${failed.join("; ")}`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <ErrorBox message={error} />
      {finding.retests.length === 0 && <p className="text-sm text-slate-500">No retests recorded.</p>}
      {[...finding.retests].reverse().map((r) => (
        <RetestCard key={r.id} finding={finding} retest={r} canEdit={canEdit} onChange={onChange} />
      ))}
      {canEdit && !open && (
        <button type="button" className="btn btn-secondary w-full" onClick={() => setOpen(true)}>
          <Plus className="h-4 w-4" aria-hidden /> Record retest manually
        </button>
      )}
      {canEdit && open && (
        <form onSubmit={add} className="space-y-3 rounded-md bg-slate-50 p-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold">Record retest</h4>
            <button
              type="button"
              className="rounded p-1 text-slate-400 hover:bg-slate-200 hover:text-slate-700"
              aria-label="Close retest form"
              onClick={() => {
                setOpen(false);
                setDraft(blank());
                setFiles([]);
              }}
            >
              <X className="h-4 w-4" aria-hidden />
            </button>
          </div>
          <RetestFields draft={draft} onChange={setDraft} />
          <StagedImages files={files} onChange={setFiles} />
          <p className="text-xs text-slate-500">Fixed → Closed · Not fixed → Open · Partially fixed → In remediation</p>
          <div className="flex items-center justify-end gap-3">
            {files.length === 0 && <span className="text-xs text-amber-700">Add at least one PoC screenshot to record the retest.</span>}
            <button className="btn btn-primary" disabled={busy || files.length === 0} title={files.length ? undefined : "Add at least one PoC screenshot"}>
              {busy ? "Saving…" : files.length ? `Add retest + ${files.length} screenshot${files.length === 1 ? "" : "s"}` : "Add retest"}
            </button>
          </div>
        </form>
      )}
    </div>
  );
}

function FindingDetails({ finding }: { finding: Finding }) {
  const meta: [string, React.ReactNode][] = [
    ["Asset type", finding.asset_type ? ASSET_TYPE_LABEL[finding.asset_type] : "—"],
    ["Category", finding.category || "—"],
    ["Due date", <DueDate key="due" date={finding.due_date} overdue={finding.overdue} />],
    ["Ease of exploitation", finding.exploitability || "Derived from CVSS"],
  ];
  const sections = [
    ["Description", finding.description],
    ["Impact", finding.impact],
    ["Steps to reproduce", finding.steps_to_reproduce],
    ["Recommendation", finding.recommendation],
  ] as const;
  return (
    <div className="space-y-6">
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
        {meta.map(([label, value]) => (
          <div key={label}>
            <dt className="text-xs font-medium text-slate-500">{label}</dt>
            <dd className="mt-0.5 text-sm text-slate-800">{value}</dd>
          </div>
        ))}
        <div className="sm:col-span-2">
          <dt className="text-xs font-medium text-slate-500">CVSS vector</dt>
          <dd className="mt-0.5 break-all font-mono text-xs text-slate-800">{finding.cvss_vector || "—"}</dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="text-xs font-medium text-slate-500">Affected assets</dt>
          <dd className="mt-0.5 text-sm text-slate-800">
            {finding.affected_assets?.length ? (
              <ul className="space-y-0.5">
                {finding.affected_assets.map((a) => (
                  <li key={a} className="break-all font-mono text-xs">
                    {a}
                  </li>
                ))}
              </ul>
            ) : (
              "—"
            )}
          </dd>
        </div>
      </dl>
      {sections.map(([label, text]) => (
        <section key={label}>
          <h3 className="mb-2 border-b border-slate-100 pb-1 text-sm font-semibold text-slate-900">{label}</h3>
          <Markup text={text} />
        </section>
      ))}
      <section>
        <h3 className="mb-2 border-b border-slate-100 pb-1 text-sm font-semibold text-slate-900">References</h3>
        {finding.references?.length ? (
          <ul className="list-disc space-y-1 pl-5 text-sm text-slate-800">
            {finding.references.map((r) => (
              <li key={r} className="break-words">
                {r.split(/(https?:\/\/\S+)/g).map((part, i) =>
                  /^https?:\/\//.test(part) ? (
                    <a key={i} href={part} target="_blank" rel="noreferrer noopener" className="text-brand-700 hover:underline">
                      {part}
                    </a>
                  ) : (
                    part
                  ),
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm italic text-slate-400">Not provided</p>
        )}
      </section>
    </div>
  );
}

function FindingView() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const params = useSearchParams();
  const toast = useToast();
  const confirm = useConfirm();
  const [finding, setFinding] = useState<Finding | null>(null);
  const [values, setValues] = useState<FindingFormValues | null>(null);
  const [editing, setEditing] = useState(params.get("edit") === "1");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [marking, setMarking] = useState(false);
  const dirty = editing && !!finding && !!values && JSON.stringify(values) !== JSON.stringify(findingToForm(finding));
  useUnsavedChanges("finding", dirty);

  useEffect(() => {
    api<Finding>(`/findings/${id}`)
      .then((f) => {
        setFinding(f);
        setValues(findingToForm(f));
      })
      .catch((e) => setError(errorMessage(e)));
  }, [id]);

  const announced = useRef(false);
  useEffect(() => {
    if (announced.current || !params.get("created")) return;
    announced.current = true;
    toast.success("Finding created. Add evidence on the right.");
  }, [params, toast]);

  function accept(f: Finding) {
    setFinding(f);
    setValues(findingToForm(f));
  }

  /** Status changes from retests/mark-fixed must not clobber an edit in progress. */
  function acceptStatus(f: Finding) {
    setFinding(f);
    setValues((v) => (v ? { ...v, status: f.status } : v));
  }

  async function persist(): Promise<boolean> {
    if (!values) return false;
    setBusy(true);
    setError(null);
    try {
      accept(await api<Finding>(`/findings/${id}`, { method: "PUT", json: findingPayload(values, false) }));
      return true;
    } catch (err) {
      setError(errorMessage(err));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (await persist()) {
      setEditing(false);
      toast.success("Finding saved");
    }
  }

  async function cancelEdit() {
    if (dirty && !(await confirm({ title: "Discard changes?", message: "Your edits to this finding will be lost.", confirmLabel: "Discard", cancelLabel: "Keep editing", danger: true })))
      return;
    if (finding) setValues(findingToForm(finding));
    setEditing(false);
  }

  async function saveToLibrary() {
    if (dirty) {
      const ok = await confirm({
        title: "Save your changes first?",
        message: "The library stores the saved version of this finding. Your unsaved edits will be saved first.",
        confirmLabel: "Save and add to library",
      });
      if (!ok || !(await persist())) return;
      setEditing(false);
    }
    setError(null);
    try {
      await api(`/findings/${id}/save-to-library`, { method: "POST" });
      toast.success("Saved to the findings library");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function markFixed() {
    setError(null);
    setMarking(true);
    try {
      acceptStatus(await api<Finding>(`/findings/${id}/mark-fixed`, { method: "POST" }));
      toast.success("Marked as fixed. The security team will verify the fix before closing the finding.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setMarking(false);
    }
  }

  if (!finding || !values) return error ? <ErrorBox message={error} /> : <Spinner />;
  const canEdit = !!finding.access?.can_test;
  const isDeveloper = !!finding.access?.is_developer;
  const developerCanMarkFixed = isDeveloper && ["open", "in_remediation"].includes(finding.status);

  return (
    <div>
      <Breadcrumbs
        items={[
          { label: "Projects", href: "/projects" },
          { label: finding.project_name, href: `/projects/${finding.project_id}` },
          { label: finding.ref },
        ]}
      />
      <PageHeader
        title={
          <span>
            <span className="mr-2 font-mono text-lg text-slate-400">{finding.ref}</span>
            {finding.title}
          </span>
        }
        subtitle={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={finding.severity} score={finding.cvss_score} />
            <FindingStatusBadge status={finding.status} />
            <span className="text-slate-500">Due</span>
            <DueDate date={finding.due_date} overdue={finding.overdue} />
          </span>
        }
        actions={
          <>
            {developerCanMarkFixed && (
              <button className="btn btn-primary" onClick={markFixed} disabled={marking} title="Tell the security team the fix is ready for verification">
                <CheckCircle2 className="h-4 w-4" aria-hidden /> {marking ? "Marking…" : "Mark as fixed"}
              </button>
            )}
            {canEdit && !editing && (
              <button className="btn btn-primary" onClick={() => setEditing(true)}>
                <Pencil className="h-4 w-4" aria-hidden /> Edit
              </button>
            )}
            {!isDeveloper && (
              <button className="btn btn-secondary" onClick={saveToLibrary} title="Store as a reusable template">
                <BookOpen className="h-4 w-4" aria-hidden /> Save to library
              </button>
            )}
            {canEdit && (
              <DeleteButton
                title="Delete finding"
                className="btn btn-ghost text-red-600 hover:bg-red-50"
                message={
                  <>
                    Delete finding <b>{finding.ref} – {finding.title}</b> and all of its evidence? This cannot be undone.
                  </>
                }
                onConfirm={async () => {
                  await api(`/findings/${id}`, { method: "DELETE" });
                  toast.success(`${finding.ref} deleted`);
                  router.push(`/projects/${finding.project_id}`);
                }}
              >
                <Trash2 className="h-4 w-4" aria-hidden /> Delete
              </DeleteButton>
            )}
          </>
        }
      />
      <div className="mb-4 space-y-2">
        <ErrorBox message={error} />
        {isDeveloper && finding.status === "ready_for_retest" && (
          <div className="rounded-md bg-blue-50 px-4 py-3 text-sm text-blue-800 ring-1 ring-blue-200">This fix is pending verification by the security team.</div>
        )}
        {isDeveloper && ["closed", "risk_accepted", "false_positive"].includes(finding.status) && (
          <div className="rounded-md bg-slate-100 px-4 py-3 text-sm text-slate-600">This finding is closed and can no longer be changed.</div>
        )}
      </div>
      <div className="grid gap-6 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        {editing && canEdit ? (
          <form onSubmit={save} className="card space-y-4 p-5">
            <FindingForm values={values} onChange={setValues} isNew={false} initialStatus={finding.status} />
            <div className="sticky bottom-0 -mx-5 -mb-5 flex items-center justify-end gap-3 rounded-b-lg border-t border-slate-200 bg-white px-5 py-3">
              {dirty && <span className="mr-auto text-sm text-amber-700">Unsaved changes</span>}
              <button type="button" className="btn btn-secondary" onClick={cancelEdit} disabled={busy}>
                Cancel
              </button>
              <button className="btn btn-primary" disabled={busy || !dirty}>
                {busy ? "Saving…" : "Save finding"}
              </button>
            </div>
          </form>
        ) : (
          <section className="card p-5">
            <FindingDetails finding={finding} />
          </section>
        )}
        <div className="space-y-6">
          <section className="card p-5">
            <h2 className="mb-3 text-lg font-semibold">Evidence</h2>
            <EvidencePanel findingId={finding.id} canEdit={canEdit} />
          </section>
          {!isDeveloper && <SavedRequestsPanel findingId={finding.id} canEdit={canEdit} />}
          <section className="card p-5">
            <div className="mb-3 flex items-center justify-between gap-3">
              <h2 className="text-lg font-semibold">Retests</h2>
              {finding.access?.can_retest && (
                <WebRetestButton
                  projectId={finding.project_id}
                  findings={[{ id: finding.id, ref: finding.ref, title: finding.title }]}
                  className="btn btn-secondary text-xs"
                  onFinished={() => api<Finding>(`/findings/${finding.id}`).then(acceptStatus)}
                />
              )}
            </div>
            <RetestPanel finding={finding} canEdit={canEdit} onChange={acceptStatus} />
          </section>
        </div>
      </div>
    </div>
  );
}

export default function FindingPage() {
  return (
    <Suspense fallback={<Spinner />}>
      <FindingView />
    </Suspense>
  );
}
