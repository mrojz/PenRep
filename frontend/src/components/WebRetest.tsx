"use client";

import { useEffect, useRef, useState } from "react";
import { api, errorMessage } from "@/lib/api";
import { useConfirm } from "./feedback";
import { ErrorBox, Field, Modal, Spinner } from "./ui";

type Options = {
  roles: string[];
  saved_requests: Record<string, number>;
  ai: boolean;
  models: { id: string; name: string }[];
  default_model: string;
  developer?: boolean;
};
type Job = {
  status: "running" | "done" | "error" | "cancelled";
  step: string;
  error: string | null;
  model: string;
  board: { ref: string; title: string; finding_id: string; verdict: string; error?: string }[];
  otp: { role: string; step: number; url: string } | null;
  log: { kind: string; text: string }[];
};
export type RetestTarget = { id: string; ref: string; title: string };

const MAX_FINDINGS = 30;

const LOG_STYLE: Record<string, string> = {
  step: "text-slate-500",
  info: "mt-2 font-semibold text-slate-800",
  ai: "text-indigo-700",
  result: "font-semibold text-emerald-700",
  error: "font-semibold text-red-600",
};
const VERDICT_STYLE: Record<string, string> = {
  fixed: "bg-emerald-100 text-emerald-800",
  "not fixed": "bg-red-100 text-red-800",
  "partially fixed": "bg-amber-100 text-amber-800",
};

/** "Retest now" from the web app: PenRep logs in with the role's saved login flow, replays the saved requests and lets the AI judge. */
export function WebRetestButton({
  projectId,
  findings,
  label = "Retest now",
  className = "btn btn-secondary",
  onFinished,
}: {
  projectId: string;
  findings: RetestTarget[];
  label?: string;
  className?: string;
  onFinished?: () => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className={className} onClick={() => setOpen(true)} disabled={findings.length === 0}>
        ✨ {label}
      </button>
      {open && (
        <WebRetestDialog
          projectId={projectId}
          findings={findings}
          onClose={(changed) => {
            setOpen(false);
            if (changed) onFinished?.();
          }}
        />
      )}
    </>
  );
}

function WebRetestDialog({ projectId, findings, onClose }: { projectId: string; findings: RetestTarget[]; onClose: (changed: boolean) => void }) {
  const confirm = useConfirm();
  const [opts, setOpts] = useState<Options | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [role, setRole] = useState("");
  const [model, setModel] = useState("");
  const [note, setNote] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [busy, setBusy] = useState(false);

  const ids = findings.map((f) => f.id).join(",");
  useEffect(() => {
    api<Options>(`/projects/${projectId}/retest-options`)
      .then((o) => {
        setOpts(o);
        setPicked(new Set(ids.split(",").filter((id) => o.saved_requests[id]).slice(0, MAX_FINDINGS)));
      })
      .catch((e) => setError(errorMessage(e)));
  }, [projectId, ids]);

  useEffect(() => {
    if (!jobId) return;
    let stop = false;
    const tick = async () => {
      try {
        const j = await api<Job>(`/retest-jobs/${jobId}`);
        if (stop) return;
        setJob(j);
        if (j.status === "running") setTimeout(tick, 1500);
      } catch (e) {
        if (!stop) setError(errorMessage(e));
      }
    };
    tick();
    return () => {
      stop = true;
    };
  }, [jobId]);

  async function start() {
    setError(null);
    setBusy(true);
    try {
      const r = await api<{ job_id: string }>(`/projects/${projectId}/retests/run`, {
        method: "POST",
        json: { finding_ids: [...picked], role, prompt: note.trim(), model },
      });
      setJobId(r.job_id);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  const running = job?.status === "running" || (jobId !== null && !job);
  const close = async () => {
    if (
      running &&
      !(await confirm({
        title: "Close while the retest runs?",
        message: "The retest keeps running on the server and its results are saved when it finishes.",
        confirmLabel: "Close window",
        cancelLabel: "Keep watching",
      }))
    )
      return;
    onClose(jobId !== null);
  };

  return (
    <Modal title={findings.length === 1 ? `✨ Retest ${findings[0].ref}` : "✨ Retest findings"} onClose={close} wide={jobId !== null}>
      <div className="space-y-4">
        <ErrorBox message={error} />
        {!jobId && !opts && !error && <Spinner />}
        {!jobId && opts && (
          <SetupForm
            opts={opts}
            findings={findings}
            picked={picked}
            setPicked={setPicked}
            role={role}
            setRole={setRole}
            model={model}
            setModel={setModel}
            note={note}
            setNote={setNote}
            busy={busy}
            onStart={start}
          />
        )}
        {jobId && <JobView jobId={jobId} job={job} onError={setError} onClose={() => onClose(true)} />}
      </div>
    </Modal>
  );
}

function SetupForm(p: {
  opts: Options;
  findings: RetestTarget[];
  picked: Set<string>;
  setPicked: (s: Set<string>) => void;
  role: string;
  setRole: (s: string) => void;
  model: string;
  setModel: (s: string) => void;
  note: string;
  setNote: (s: string) => void;
  busy: boolean;
  onStart: () => void;
}) {
  const { opts, findings, picked } = p;
  const toggle = (id: string) => {
    const next = new Set(picked);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    p.setPicked(next);
  };
  return (
    <>
      <p className="text-sm text-slate-600">
        The PenRep server logs in with the project&apos;s saved login flow (recorded in Burp), replays each finding&apos;s saved requests with the
        fresh session and asks the AI whether the issue is fixed. You will be asked here for any one-time code.
      </p>
      {!opts.ai && <ErrorBox message="The AI assistant is not configured. An administrator can set it up under Settings → AI provider." />}
      {findings.length > 1 && (
        <div className="max-h-64 space-y-1 overflow-y-auto rounded-md border border-slate-200 p-2">
          {findings.map((f) => {
            const n = opts.saved_requests[f.id] ?? 0;
            return (
              <label key={f.id} className={`flex items-center gap-2 text-sm ${n ? "" : "text-slate-400"}`}>
                <input type="checkbox" checked={picked.has(f.id)} disabled={!n} onChange={() => toggle(f.id)} />
                <span className="font-mono text-xs">{f.ref}</span>
                <span className="truncate">{f.title}</span>
                <span className="ml-auto shrink-0 text-xs">{n ? `${n} request${n === 1 ? "" : "s"}` : "no saved request"}</span>
              </label>
            );
          })}
        </div>
      )}
      {findings.length === 1 && !opts.saved_requests[findings[0].id] && (
        <ErrorBox message="This finding has no saved request to replay. Send the request to PenRep from Burp first, or record the retest manually." />
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Session role" hint="For saved requests without a role. Requests that have a role use its login flow.">
          <select className="input" value={p.role} onChange={(e) => p.setRole(e.target.value)}>
            <option value="">{opts.roles.length === 1 ? `Automatic (${opts.roles[0]})` : opts.roles.length ? "Automatic" : "No login flow saved"}</option>
            {opts.roles.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
        </Field>
        <Field label="AI model">
          <select className="input" value={p.model} onChange={(e) => p.setModel(e.target.value)}>
            <option value="">Default ({opts.default_model})</option>
            {opts.models
              .filter((m) => m.id !== opts.default_model)
              .map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name}
                </option>
              ))}
          </select>
        </Field>
      </div>
      {opts.roles.length === 0 && (
        <p className="text-xs text-amber-700">
          No login flow is saved for this project, so requests are sent with the session they were saved with (fine for unauthenticated
          endpoints). Record one in Burp: PenRep tab → Login flows.
        </p>
      )}
      {opts.developer ? (
        <p className="text-xs text-slate-500">If the AI judges a finding fixed, it moves to Pending Verification until the security team confirms it.</p>
      ) : (
        <Field label="Note for the AI (optional)" hint="e.g. what the developer changed. Leave empty for the standard retest instruction.">
          <textarea className="input" rows={2} maxLength={4000} value={p.note} onChange={(e) => p.setNote(e.target.value)} />
        </Field>
      )}
      <div className="flex justify-end">
        <button className="btn btn-primary" disabled={p.busy || picked.size === 0 || picked.size > MAX_FINDINGS || !opts.ai} onClick={p.onStart}>
          {p.busy ? "Starting…" : picked.size > MAX_FINDINGS ? `At most ${MAX_FINDINGS} findings at a time` : `Start retest${picked.size > 1 ? ` (${picked.size} findings)` : ""}`}
        </button>
      </div>
    </>
  );
}

function JobView({ jobId, job, onError, onClose }: { jobId: string; job: Job | null; onError: (e: string | null) => void; onClose: () => void }) {
  const [code, setCode] = useState("");
  const [sending, setSending] = useState(false);
  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [job?.log.length]);

  async function post(path: string, json?: object) {
    onError(null);
    setSending(true);
    try {
      await api(`/retest-jobs/${jobId}/${path}`, { method: "POST", json: json ?? {} });
    } catch (e) {
      onError(errorMessage(e));
    } finally {
      setSending(false);
    }
  }

  if (!job) return <Spinner label="Starting…" />;
  const running = job.status === "running";
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3 text-sm">
        <span className="font-medium">
          {running ? <span className="animate-pulse">● </span> : null}
          {job.step}
        </span>
        <span className="text-xs text-slate-500">AI model: {job.model}</span>
      </div>
      {job.otp && (
        <form
          className="flex flex-wrap items-end gap-2 rounded-md border border-amber-300 bg-amber-50 p-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (code.trim()) post("otp", { code: code.trim() }).then(() => setCode(""));
          }}
        >
          <Field label={`One-time code for "${job.otp.role}" (login step ${job.otp.step})`} hint={job.otp.url} className="flex-1">
            <input className="input font-mono" autoFocus autoComplete="one-time-code" maxLength={64} value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
          <button className="btn btn-primary" disabled={sending || !code.trim()}>
            Continue
          </button>
          <button type="button" className="btn btn-secondary" disabled={sending} onClick={() => post("otp", { code: "" })}>
            Skip
          </button>
        </form>
      )}
      <div ref={logRef} className="max-h-[50vh] overflow-y-auto rounded-md bg-slate-50 p-3 font-mono text-xs leading-relaxed">
        {job.log.map((e, i) => (
          <div key={i} className={`whitespace-pre-wrap break-words ${LOG_STYLE[e.kind] ?? ""}`}>
            {e.text}
          </div>
        ))}
      </div>
      {job.board.length > 0 && (
        <table className="table-base text-sm">
          <tbody>
            {job.board.map((b) => (
              <tr key={b.finding_id}>
                <td className="whitespace-nowrap font-mono text-xs">{b.ref}</td>
                <td>{b.title}</td>
                <td className="text-right">
                  <span className={`rounded px-2 py-0.5 text-xs font-semibold ${VERDICT_STYLE[b.verdict] ?? "bg-slate-100 text-slate-700"}`}>
                    {b.verdict || "—"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="flex justify-end gap-2">
        {running ? (
          <button className="btn btn-secondary" disabled={sending} onClick={() => post("cancel")}>
            Cancel retest
          </button>
        ) : (
          <button className="btn btn-primary" onClick={onClose}>
            Close
          </button>
        )}
      </div>
    </div>
  );
}
