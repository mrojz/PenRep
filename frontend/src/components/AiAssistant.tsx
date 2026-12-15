"use client";

import { Check, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, errorMessage } from "@/lib/api";
import { ASSET_TYPE_LABEL, SEVERITY_LABEL } from "@/lib/constants";
import type { AssetType, Severity } from "@/lib/types";
import { cleanLines } from "./ui";
import type { FindingFormValues } from "./FindingForm";

export type AiField =
  | "title"
  | "asset_type"
  | "severity"
  | "cvss_vector"
  | "category"
  | "exploitability"
  | "affected_assets"
  | "description"
  | "impact"
  | "steps_to_reproduce"
  | "recommendation"
  | "references";

export type Suggestions = Partial<Pick<FindingFormValues, AiField>>;
export interface AiResult {
  suggestions: Suggestions;
  summary: string;
}

export const AI_FIELD_LABEL: Record<AiField, string> = {
  title: "Title",
  asset_type: "Asset type",
  severity: "Severity",
  cvss_vector: "CVSS vector",
  category: "Category",
  exploitability: "Ease of exploitation",
  affected_assets: "Affected assets",
  description: "Description",
  impact: "Impact",
  steps_to_reproduce: "Steps to reproduce",
  recommendation: "Recommendation",
  references: "References",
};
export const AI_FIELD_ORDER = Object.keys(AI_FIELD_LABEL) as AiField[];

type AiMode = "full" | "rewrite" | "fill" | "concise";

const QUICK_ACTIONS: { label: string; mode: AiMode; title: string }[] = [
  { label: "Write full finding", mode: "full", title: "Draft every field in the house style from your description" },
  { label: "Improve wording", mode: "rewrite", title: "Rewrite existing text into the house style without changing facts" },
  { label: "Fill missing fields", mode: "fill", title: "Only complete fields that are empty" },
  { label: "Make concise", mode: "concise", title: "Shorten long text while keeping technical details" },
];

let statusPromise: Promise<{ enabled: boolean; model: string | null }> | null = null;

export function useAiEnabled() {
  const [enabled, setEnabled] = useState(false);
  useEffect(() => {
    statusPromise ??= api<{ enabled: boolean; model: string | null }>("/ai/status").catch(() => {
      statusPromise = null;
      return { enabled: false, model: null };
    });
    let alive = true;
    statusPromise.then((s) => alive && setEnabled(s.enabled));
    return () => {
      alive = false;
    };
  }, []);
  return enabled;
}

function findingContext(v: FindingFormValues) {
  const ctx: Record<string, unknown> = {
    title: v.title,
    asset_type: v.asset_type,
    severity: v.severity,
    cvss_vector: v.cvss_vector,
    category: v.category,
    exploitability: v.exploitability,
    affected_assets: cleanLines(v.affected_assets),
    description: v.description,
    impact: v.impact,
    steps_to_reproduce: v.steps_to_reproduce,
    recommendation: v.recommendation,
    references: cleanLines(v.references),
  };
  for (const [k, val] of Object.entries(ctx)) {
    if (val === null || val === "" || (Array.isArray(val) && val.length === 0)) delete ctx[k];
  }
  return ctx;
}

export function displayValue(field: AiField, value: unknown): string {
  if (value === null || value === undefined || value === "") return "";
  if (Array.isArray(value)) return value.join("\n");
  if (field === "severity") return SEVERITY_LABEL[value as Severity] ?? String(value);
  if (field === "asset_type") return ASSET_TYPE_LABEL[value as AssetType] ?? String(value);
  return String(value);
}

type Part = { text: string; kind: "same" | "add" | "del" };

/** Word-level diff (LCS). Returns null when the texts are too large to diff cheaply. */
export function wordDiff(before: string, after: string): Part[] | null {
  const a = before.split(/(\s+)/).filter(Boolean);
  const b = after.split(/(\s+)/).filter(Boolean);
  if (a.length * b.length > 400_000) return null;
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const parts: Part[] = [];
  const push = (text: string, kind: Part["kind"]) => {
    const last = parts[parts.length - 1];
    if (last && last.kind === kind) last.text += text;
    else parts.push({ text, kind });
  };
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      push(a[i], "same");
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      push(a[i++], "del");
    } else {
      push(b[j++], "add");
    }
  }
  while (i < n) push(a[i++], "del");
  while (j < m) push(b[j++], "add");
  return parts;
}

/** Inline suggestion shown directly under a form field. */
export function FieldSuggestion({
  field,
  current,
  suggested,
  onAccept,
  onReject,
}: {
  field: AiField;
  current: unknown;
  suggested: unknown;
  onAccept: () => void;
  onReject: () => void;
}) {
  const [showDiff, setShowDiff] = useState(true);
  const before = displayValue(field, current);
  const after = displayValue(field, suggested);
  const parts = before && showDiff ? wordDiff(before, after) : null;
  const mono = field === "cvss_vector" || field === "affected_assets" || field === "references";

  return (
    <div data-ai-suggestion={field} className="mt-2 overflow-hidden rounded-md border border-violet-300 bg-violet-50/70 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-violet-200 px-3 py-1.5">
        <span className="text-xs font-semibold text-violet-800">
          ✨ Suggested {AI_FIELD_LABEL[field].toLowerCase()}
          {!before && <span className="ml-1 font-normal text-violet-600">(currently empty)</span>}
        </span>
        <span className="flex items-center gap-1">
          {before && (
            <button type="button" className="px-2 py-0.5 text-xs text-violet-700 hover:underline" onClick={() => setShowDiff((x) => !x)}>
              {showDiff ? "Show result" : "Show changes"}
            </button>
          )}
          <button type="button" className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs text-slate-700 hover:bg-slate-50" onClick={onReject}>
            <X className="inline h-3 w-3" aria-hidden /> Reject
          </button>
          <button type="button" className="rounded bg-violet-600 px-2 py-0.5 text-xs font-medium text-white hover:bg-violet-700" onClick={onAccept}>
            <Check className="inline h-3 w-3" aria-hidden /> Accept
          </button>
        </span>
      </div>
      <div className={`max-h-72 overflow-y-auto whitespace-pre-wrap break-words bg-white px-3 py-2 text-sm text-slate-800 ${mono ? "font-mono text-xs" : ""}`}>
        {parts
          ? parts.map((p, i) =>
              p.kind === "same" ? (
                <span key={i}>{p.text}</span>
              ) : p.kind === "add" ? (
                <span key={i} className="rounded-sm bg-emerald-100 text-emerald-900">
                  {p.text}
                </span>
              ) : (
                <span key={i} className="rounded-sm bg-red-100 text-red-700 line-through">
                  {p.text}
                </span>
              ),
            )
          : after}
      </div>
    </div>
  );
}

/** Sticky bar summarising pending suggestions with bulk actions. */
export function AiReviewBar({
  result,
  onAcceptAll,
  onRejectAll,
}: {
  result: AiResult;
  onAcceptAll: () => void;
  onRejectAll: () => void;
}) {
  const count = AI_FIELD_ORDER.filter((f) => f in result.suggestions).length;
  if (count === 0) return null;
  return (
    <div className="sticky top-0 z-20 -mx-1 flex flex-wrap items-center justify-between gap-2 rounded-md border border-violet-300 bg-violet-100/95 px-3 py-2 shadow-sm backdrop-blur">
      <div className="min-w-0 text-sm text-violet-900">
        <b>
          ✨ {count} suggested change{count === 1 ? "" : "s"}
        </b>
        {result.summary && <span className="ml-2 text-violet-800">{result.summary}</span>}
      </div>
      <div className="flex shrink-0 gap-2">
        <button
          type="button"
          className="btn btn-secondary px-2 py-1 text-xs"
          onClick={() => document.querySelector("[data-ai-suggestion]")?.scrollIntoView({ behavior: "smooth", block: "center" })}
        >
          Review ↓
        </button>
        <button type="button" className="btn btn-secondary px-2 py-1 text-xs" onClick={onRejectAll}>
          Reject all
        </button>
        <button type="button" className="btn btn-primary px-2 py-1 text-xs" onClick={onAcceptAll}>
          Accept all
        </button>
      </div>
    </div>
  );
}

/** Compact prompt bar: describe the vulnerability or pick a quick action; results are shown inline per field. */
export function AiPromptBar({ values, onResult }: { values: FindingFormValues; onResult: (r: AiResult) => void }) {
  const [prompt, setPrompt] = useState("");
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [note, setNote] = useState<{ text: string; error?: boolean } | null>(null);
  const request = useRef(0);
  const box = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (!busy) return;
    const started = Date.now();
    const t = setInterval(() => setElapsed(Math.round((Date.now() - started) / 1000)), 500);
    return () => clearInterval(t);
  }, [busy]);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 200)}px`;
  }, [prompt]);

  async function send(mode?: AiMode) {
    const text = prompt.trim();
    if ((!text && !mode) || busy) return;
    const id = ++request.current;
    setBusy(true);
    setElapsed(0);
    setNote(null);
    try {
      const r = await api<AiResult>("/ai/finding-suggest", { json: { prompt: text, mode: mode ?? "auto", finding: findingContext(values) } });
      if (id !== request.current) return;
      const n = AI_FIELD_ORDER.filter((f) => f in r.suggestions).length;
      if (n === 0) setNote({ text: `No changes suggested.${r.summary ? ` ${r.summary}` : ""}` });
      else setPrompt("");
      onResult(r);
    } catch (e) {
      if (id === request.current) setNote({ text: errorMessage(e), error: true });
    } finally {
      if (id === request.current) setBusy(false);
    }
  }

  function cancel() {
    request.current++;
    setBusy(false);
    setNote({ text: "Request cancelled." });
  }

  return (
    <div className="rounded-lg border border-violet-200 bg-gradient-to-r from-violet-50 to-white p-3">
      <div className="flex items-end gap-2">
        <textarea
          ref={box}
          className="input min-h-[38px] resize-none py-2"
          rows={1}
          maxLength={8000}
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void send();
            }
          }}
          placeholder="✨ Ask AI: describe the vulnerability or what to change…  (Enter to send · Shift+Enter for a new line)"
          disabled={busy}
          aria-label="AI prompt"
        />
        {busy ? (
          <button type="button" className="btn btn-secondary shrink-0" onClick={cancel}>
            Cancel
          </button>
        ) : (
          <button type="button" className="btn btn-primary shrink-0" onClick={() => send()} disabled={!prompt.trim()}>
            ✨ Ask
          </button>
        )}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        {QUICK_ACTIONS.map((a) => (
          <button
            key={a.label}
            type="button"
            title={a.title}
            disabled={busy}
            onClick={() => send(a.mode)}
            className="rounded-full border border-violet-200 bg-white px-2.5 py-0.5 text-xs text-violet-800 hover:border-violet-400 hover:bg-violet-50 disabled:opacity-50"
          >
            {a.label}
          </button>
        ))}
        <span className="ml-auto text-[11px] text-slate-500">
          {busy ? (
            <span className="inline-flex items-center gap-1.5 text-violet-700">
              <span className="h-3 w-3 animate-spin rounded-full border-2 border-violet-300 border-t-violet-700" />
              AI is thinking… {elapsed}s
            </span>
          ) : (
            "Prompt and current fields are sent to the configured AI model – no secrets or real credentials."
          )}
        </span>
      </div>
      {note && <p className={`mt-2 text-xs ${note.error ? "text-red-600" : "text-slate-600"}`}>{note.text}</p>}
    </div>
  );
}

export function SuggestReferencesButton({ values, onChange }: { values: FindingFormValues; onChange: (v: FindingFormValues) => void }) {
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; error?: boolean } | null>(null);

  async function run() {
    setBusy(true);
    setNote(null);
    try {
      const r = await api<{ references: string[] }>("/ai/references", { json: { finding: findingContext(values) } });
      const existing = cleanLines(values.references);
      const same = r.references.length === existing.length && r.references.every((x, i) => x === existing[i]);
      if (r.references.length && !same) onChange({ ...values, references: r.references });
      setNote({ text: !r.references.length ? "No references found." : same ? "References are already up to date." : `References updated (${r.references.length}).` });
    } catch (e) {
      setNote({ text: errorMessage(e), error: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <span className="flex items-center gap-2">
      {note && <span className={`text-xs ${note.error ? "text-red-600" : "text-slate-500"}`}>{note.text}</span>}
      <button type="button" className="btn btn-secondary px-2 py-1 text-xs" onClick={run} disabled={busy} title="Suggest references with AI based on this finding">
        {busy ? "Searching…" : "✨ Suggest references"}
      </button>
    </span>
  );
}
