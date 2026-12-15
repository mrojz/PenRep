"use client";

import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "@/lib/api";
import { DeleteButton, ErrorBox, formatDate } from "./ui";

type LoginFlow = {
  id: string;
  role: string;
  steps: { method: string; url: string; otp: boolean }[];
  created_by: string;
  updated_at: string;
  uses: { user: string; action: string; at: string }[];
  analysis?: {
    verdict: "automatic" | "needs_code" | "not_replayable";
    reason: string;
    summary: string;
    session: string;
    verified: boolean;
  } | null;
};

const VERDICTS = {
  automatic: { label: "✨ Replays automatically", cls: "bg-emerald-50 text-emerald-700 ring-emerald-200" },
  needs_code: { label: "✨ Needs a code at each login", cls: "bg-amber-50 text-amber-800 ring-amber-200" },
  not_replayable: { label: "✨ Can't be replayed automatically", cls: "bg-red-50 text-red-700 ring-red-200" },
};

/** Login flows recorded in Burp for fresh retest sessions. Only the method and URL of each step are shown, never the requests. */
export function LoginFlowsPanel({ projectId }: { projectId: string }) {
  const [flows, setFlows] = useState<LoginFlow[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api<LoginFlow[]>(`/projects/${projectId}/login-flows`)
      .then(setFlows)
      .catch((e) => setError(errorMessage(e)));
  }, [projectId]);

  useEffect(load, [load]);

  async function remove(id: string) {
    await api(`/projects/${projectId}/login-flows/${id}`, { method: "DELETE" });
    setFlows((list) => (list ? list.filter((f) => f.id !== id) : list));
  }

  return (
    <div className="card p-5">
      <h3 className="mb-1 font-semibold">Login flows (retest sessions)</h3>
      <p className="mb-3 text-sm text-slate-500">
        Recorded in Burp with right-click › <b>Save as PenRep login flow</b>. ✨ AI works out each step, the values carried between them,
        where the session token is, and whether a person must type a code (passwords are masked before it reads them). Before a retest,
        the Burp extension replays the role&apos;s login (asking for a new one-time code if needed) so saved requests get a fresh
        session. The requests include the test account&apos;s
        password: they are encrypted, only sent to the project&apos;s testers through a read &amp; write Burp token, and never shown here.
      </p>
      <ErrorBox message={error} />
      {flows && flows.length === 0 && <p className="text-sm text-slate-400">No login flows recorded for this project.</p>}
      <div className="space-y-3">
        {flows?.map((f) => (
          <div key={f.id} className="rounded border border-slate-200 p-3">
            <div className="flex items-center gap-2">
              <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs font-medium text-indigo-700">{f.role}</span>
              <span className="mr-auto text-xs text-slate-400">
                Recorded by {f.created_by} · {formatDate(f.updated_at)}
              </span>
              <DeleteButton
                title={`Delete login flow "${f.role}"`}
                message="Burp can no longer log in as this role for retests (it falls back to the newest session in Proxy history)."
                onConfirm={() => remove(f.id)}
              />
            </div>
            {f.analysis && (
              <div className="mt-2 space-y-1 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ${VERDICTS[f.analysis.verdict].cls}`}>
                    {VERDICTS[f.analysis.verdict].label}
                  </span>
                  {f.analysis.verified ? (
                    <span className="text-xs text-emerald-700">Test login worked in Burp before saving</span>
                  ) : (
                    <span className="text-xs text-slate-400">Not tested before saving</span>
                  )}
                </div>
                {f.analysis.reason && <p className="text-slate-600">{f.analysis.reason}</p>}
                {f.analysis.session && <p className="text-xs text-slate-500">Session: {f.analysis.session}</p>}
                {f.analysis.summary && (
                  <details className="text-xs text-slate-500">
                    <summary className="cursor-pointer">How the login works</summary>
                    <p className="mt-1 whitespace-pre-line">{f.analysis.summary}</p>
                  </details>
                )}
              </div>
            )}
            <ol className="mt-2 list-decimal space-y-0.5 pl-6 font-mono text-xs text-slate-600">
              {f.steps.map((s, i) => (
                <li key={i} className="break-all">
                  {s.method} {s.url}
                  {s.otp && <span className="ml-2 font-sans text-amber-700">(one-time code asked at replay)</span>}
                </li>
              ))}
            </ol>
            {f.uses.length > 0 && (
              <details className="mt-2 text-xs text-slate-500">
                <summary className="cursor-pointer">Recent use ({f.uses.length})</summary>
                <ul className="mt-1 space-y-0.5 pl-4">
                  {f.uses.map((u, i) => (
                    <li key={i}>
                      {formatDate(u.at)} · {u.user} · {u.action}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
