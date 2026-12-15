"use client";

import { useEffect, useState } from "react";
import { api, errorMessage } from "@/lib/api";
import { DeleteButton, ErrorBox, formatDate } from "./ui";

type SavedRequest = {
  id: string;
  url: string;
  label: string;
  role: string;
  request: string;
  response: string | null;
  created_at: string;
  created_by: string;
};

const SKIP_HEADERS = new Set(["host", "content-length", "connection"]);

function quote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/** Converts a raw HTTP/1.x request into an equivalent curl command. */
export function toCurl(raw: string, url: string): string {
  const text = raw.replace(/\r\n/g, "\n");
  const split = text.indexOf("\n\n");
  const head = split === -1 ? text : text.slice(0, split);
  const body = split === -1 ? "" : text.slice(split + 2);
  const [requestLine, ...headerLines] = head.split("\n");
  const method = requestLine.split(" ")[0] || "GET";
  const parts = ["curl", "-i", "-X", method, quote(url)];
  for (const line of headerLines) {
    const name = line.split(":", 1)[0].trim().toLowerCase();
    if (line.trim() && !SKIP_HEADERS.has(name)) parts.push("-H", quote(line.trim()));
  }
  if (body) parts.push("--data-raw", quote(body));
  return parts.join(" ");
}

function RoleField({ req, canEdit, onSave }: { req: SavedRequest; canEdit: boolean; onSave: (role: string) => Promise<void> }) {
  const [value, setValue] = useState(req.role);
  const [state, setState] = useState<string | null>(null);

  async function save() {
    if (value.trim() === req.role) return;
    setState("Saving...");
    try {
      await onSave(value.trim());
      setState("Saved");
      setTimeout(() => setState(null), 1500);
    } catch (e) {
      setState(errorMessage(e));
    }
  }

  if (!canEdit) {
    return req.role ? <span className="rounded bg-indigo-50 px-2 py-0.5 text-xs font-medium text-indigo-700">Session: {req.role}</span> : null;
  }
  return (
    <label className="flex items-center gap-1 text-slate-500" title="Login-flow role whose fresh session Burp uses when replaying this request">
      Session role
      <input
        className="input w-28 px-2 py-0.5 text-xs"
        value={value}
        placeholder="any"
        maxLength={60}
        onChange={(e) => setValue(e.target.value)}
        onBlur={save}
        onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()}
      />
      {state && <span className="text-slate-400">{state}</span>}
    </label>
  );
}

function RequestItem({
  req,
  canEdit,
  onDelete,
  onRole,
}: {
  req: SavedRequest;
  canEdit: boolean;
  onDelete: () => Promise<void>;
  onRole: (role: string) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  async function copy(what: string, text: string) {
    await navigator.clipboard.writeText(text);
    setCopied(what);
    setTimeout(() => setCopied(null), 1500);
  }

  return (
    <div className="card overflow-hidden">
      <button
        className="block w-full break-all border-b border-slate-100 bg-slate-50 px-3 pt-2 text-left font-mono text-xs text-slate-700"
        onClick={() => setOpen(!open)}
        title={open ? "Hide request" : "Show request"}
      >
        {open ? "▾" : "▸"} {req.label}
      </button>
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-100 bg-slate-50 px-3 pb-1 text-xs">
        <span className="mr-auto text-slate-400">
          {formatDate(req.created_at)} · {req.created_by}
        </span>
        <RoleField req={req} canEdit={canEdit} onSave={onRole} />
        <button className="btn btn-ghost px-2 py-1" onClick={() => copy("raw", req.request)}>
          {copied === "raw" ? "Copied" : "Copy"}
        </button>
        <button className="btn btn-ghost px-2 py-1" onClick={() => copy("curl", toCurl(req.request, req.url))}>
          {copied === "curl" ? "Copied" : "Copy as cURL"}
        </button>
        {canEdit && (
          <DeleteButton
            title="Delete saved request"
            message="The request is no longer available for replay. Evidence screenshots are not affected."
            onConfirm={onDelete}
          />
        )}
      </div>
      {open && (
        <div className="space-y-2 p-3">
          <div className="truncate text-xs text-slate-500">{req.url}</div>
          <pre className="max-h-80 overflow-auto rounded bg-slate-900 p-3 text-xs text-slate-100">{req.request}</pre>
          {req.response && (
            <details>
              <summary className="cursor-pointer text-xs text-slate-500">Original response</summary>
              <pre className="mt-2 max-h-80 overflow-auto rounded bg-slate-900 p-3 text-xs text-slate-100">{req.response}</pre>
            </details>
          )}
        </div>
      )}
    </div>
  );
}

export function SavedRequestsPanel({ findingId, canEdit }: { findingId: string; canEdit: boolean }) {
  const [items, setItems] = useState<SavedRequest[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<SavedRequest[]>(`/findings/${findingId}/requests`)
      .then(setItems)
      .catch((e) => setError(errorMessage(e)));
  }, [findingId]);

  async function remove(id: string) {
    await api(`/findings/${findingId}/requests/${id}`, { method: "DELETE" });
    setItems((list) => (list ? list.filter((r) => r.id !== id) : list));
  }

  async function setRole(id: string, role: string) {
    await api(`/findings/${findingId}/requests/${id}`, { method: "PATCH", json: { role } });
    setItems((list) => (list ? list.map((r) => (r.id === id ? { ...r, role } : r)) : list));
  }

  if (error) return <ErrorBox message={error} />;
  if (!items || items.length === 0) return null;
  return (
    <section className="card p-5">
      <h2 className="mb-1 text-lg font-semibold">Saved requests</h2>
      <p className="mb-3 text-xs text-slate-500">
        Requests that demonstrated this finding, saved from Burp. Replay them for a retest with <b>Retest now</b> (below, PenRep logs in with
        the request&apos;s session role and replays them), with <b>Replay &amp; retest</b> or <b>Open saved request in Repeater</b> in the Burp
        extension, or copy them here.
      </p>
      <div className="space-y-2">
        {items.map((r) => (
          <RequestItem key={r.id} req={r} canEdit={canEdit} onDelete={() => remove(r.id)} onRole={(role) => setRole(r.id, role)} />
        ))}
      </div>
    </section>
  );
}
