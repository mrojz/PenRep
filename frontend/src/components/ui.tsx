"use client";

import { AlertTriangle, ArrowDown, ArrowUp, ArrowUpDown, ChevronRight, Loader2, Trash2, X } from "lucide-react";
import Link from "next/link";
import { Fragment, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  FINDING_STATUS_LABEL,
  FINDING_STATUS_STYLE,
  PROJECT_STATUS_LABEL,
  PROJECT_STATUS_STYLE,
  SEVERITIES,
  SEVERITY_COLOR,
  SEVERITY_LABEL,
} from "@/lib/constants";
import type { FindingStatus, ProjectStatus, Severity } from "@/lib/types";

export function SeverityBadge({ severity, score }: { severity: Severity; score?: number | null }) {
  return (
    <span
      className="inline-flex items-center gap-1 whitespace-nowrap rounded px-2 py-0.5 text-xs font-semibold text-white"
      style={{ backgroundColor: SEVERITY_COLOR[severity] }}
    >
      {SEVERITY_LABEL[severity]}
      {score !== undefined && score !== null && <span className="opacity-80">· {score.toFixed(1)}</span>}
    </span>
  );
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span className={`whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${FINDING_STATUS_STYLE[status]}`}>
      {FINDING_STATUS_LABEL[status]}
    </span>
  );
}

export function ProjectStatusBadge({ status }: { status: ProjectStatus }) {
  return (
    <span className={`whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${PROJECT_STATUS_STYLE[status]}`}>
      {PROJECT_STATUS_LABEL[status]}
    </span>
  );
}

/** Due date with a non-colour "Overdue" cue. */
export function DueDate({ date, overdue }: { date?: string | null; overdue?: boolean }) {
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap ${overdue ? "font-semibold text-red-700" : ""}`}>
      {overdue && <AlertTriangle className="h-3.5 w-3.5" aria-hidden />}
      {formatDate(date)}
      {overdue && <span className="sr-only sm:not-sr-only sm:text-xs sm:font-medium">overdue</span>}
    </span>
  );
}

export function Spinner({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 p-10 text-sm text-slate-500" role="status">
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
      {label}
    </div>
  );
}

export function ErrorBox({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <div className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700" role="alert">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <span>{message}</span>
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
  className = "",
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <label className={`block ${className}`}>
      <span className="label">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  );
}

export function Breadcrumbs({ items }: { items: { label: React.ReactNode; href?: string }[] }) {
  return (
    <nav aria-label="Breadcrumb" className="mb-2 flex flex-wrap items-center gap-1 text-sm text-slate-500">
      {items.map((it, i) => (
        <Fragment key={i}>
          {i > 0 && <ChevronRight className="h-3.5 w-3.5 text-slate-400" aria-hidden />}
          {it.href ? (
            <Link href={it.href} className="hover:text-slate-800 hover:underline">
              {it.label}
            </Link>
          ) : (
            <span className="max-w-[40ch] truncate text-slate-700" aria-current="page">
              {it.label}
            </span>
          )}
        </Fragment>
      ))}
    </nav>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: React.ReactNode; subtitle?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
        {subtitle && <div className="mt-1 text-sm text-slate-500">{subtitle}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Tabs<K extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: readonly (readonly [K, string])[];
  active: K;
  onChange: (key: K) => void;
}) {
  return (
    <div role="tablist" className="mb-5 flex gap-1 overflow-x-auto border-b border-slate-200">
      {tabs.map(([key, label]) => (
        <button
          key={key}
          role="tab"
          aria-selected={active === key}
          onClick={() => onChange(key)}
          className={`-mb-px whitespace-nowrap border-b-2 px-4 py-2 text-sm font-medium transition ${
            active === key ? "border-brand-600 text-brand-800" : "border-transparent text-slate-500 hover:border-slate-300 hover:text-slate-800"
          }`}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
  wide = false,
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  wide?: boolean;
}) {
  const titleId = useId();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      // only the top-most dialog reacts, so Escape on a confirm doesn't also close the dialog behind it
      const dialogs = document.querySelectorAll('[role="dialog"][aria-modal="true"]');
      if (dialogs[dialogs.length - 1] === ref.current) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-900/50 p-4 sm:p-10">
      <div ref={ref} className={`card w-full ${wide ? "max-w-6xl" : "max-w-2xl"}`} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3">
          <h2 id={titleId} className="text-lg font-semibold">
            {title}
          </h2>
          <button className="btn btn-ghost p-1.5" onClick={onClose} aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

/**
 * Delete button with an in-app confirmation dialog (the browser's confirm() can be silently
 * suppressed). onConfirm errors are shown in the dialog.
 */
export function DeleteButton({
  title,
  message,
  onConfirm,
  className = "rounded p-1 text-slate-400 hover:bg-red-50 hover:text-red-600",
  confirmLabel = "Delete",
  children,
}: {
  title: string;
  message: React.ReactNode;
  onConfirm: () => Promise<void>;
  className?: string;
  confirmLabel?: string;
  children?: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function confirmDelete() {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      setOpen(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        className={className}
        title={title}
        aria-label={title}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          setError(null);
          setOpen(true);
        }}
      >
        {children ?? <Trash2 className="h-4 w-4" aria-hidden />}
      </button>
      {open && (
        <Modal title={title} onClose={() => !busy && setOpen(false)}>
          <div className="space-y-4">
            <div className="text-sm text-slate-700">{message}</div>
            <ErrorBox message={error} />
            <div className="flex justify-end gap-2">
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => setOpen(false)}>
                Cancel
              </button>
              <button type="button" className="btn btn-danger" disabled={busy} onClick={confirmDelete} autoFocus>
                {busy ? (confirmLabel === "Delete" ? "Deleting…" : "Working…") : confirmLabel}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </>
  );
}

export function EmptyState({ children }: { children: React.ReactNode }) {
  return <div className="rounded-lg border border-dashed border-slate-300 bg-white/60 p-8 text-center text-sm text-slate-500">{children}</div>;
}

/** Textarea where each line is a list item. */
export function LinesInput({
  value,
  onChange,
  rows = 3,
  disabled,
  placeholder,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  rows?: number;
  disabled?: boolean;
  placeholder?: string;
}) {
  return (
    <textarea
      className="input font-mono text-xs"
      rows={rows}
      disabled={disabled}
      placeholder={placeholder}
      value={value.join("\n")}
      onChange={(e) => onChange(e.target.value.split("\n"))}
    />
  );
}

export function cleanLines(values: string[] | undefined): string[] {
  return (values ?? []).map((v) => v.trim()).filter(Boolean);
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "2026-12-13" or an ISO timestamp -> "13 Dec 2026" (no timezone shift). */
export function formatDate(value?: string | null): string {
  if (!value) return "—";
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(value);
  if (!m) return value;
  return `${Number(m[3])} ${MONTHS[Number(m[2]) - 1]} ${m[1]}`;
}

// ---------------------------------------------------------------- sortable tables
export type SortDir = "asc" | "desc";
export interface SortState<K extends string> {
  key: K;
  dir: SortDir;
}
type SortValue = string | number | null | undefined;

export function useSort<T, K extends string>(rows: T[], accessors: Record<K, (row: T) => SortValue>, initial: SortState<K>) {
  const [sort, setSort] = useState<SortState<K>>(initial);
  const sorted = useMemo(() => {
    const get = accessors[sort.key];
    const factor = sort.dir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      const x = get(a);
      const y = get(b);
      // empty values always last
      if (x === null || x === undefined || x === "") return y === null || y === undefined || y === "" ? 0 : 1;
      if (y === null || y === undefined || y === "") return -1;
      return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * factor;
    });
    // accessors are static per call site
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, sort]);
  const toggle = (key: K) => setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));
  return { sorted, sort, toggle };
}

export function SortTh<K extends string>({
  label,
  k,
  sort,
  onSort,
  className = "",
}: {
  label: string;
  k: K;
  sort: SortState<K>;
  onSort: (k: K) => void;
  className?: string;
}) {
  const active = sort.key === k;
  const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  return (
    <th className={className} aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
      <button type="button" onClick={() => onSort(k)} className={`inline-flex items-center gap-1 hover:text-slate-900 ${active ? "text-slate-900" : ""}`}>
        {label}
        <Icon className={`h-3 w-3 ${active ? "" : "opacity-40"}`} aria-hidden />
      </button>
    </th>
  );
}

export const severityRank = (s: Severity) => SEVERITIES.indexOf(s);
export const statusRank = (s: FindingStatus) => Object.keys(FINDING_STATUS_LABEL).indexOf(s);

/** Row click navigates unless the click was on an interactive element inside the row. */
export function rowClick(href: string, push: (href: string) => void) {
  return (e: React.MouseEvent) => {
    if ((e.target as Element).closest("a, button, input, select, textarea, label")) return;
    if (e.ctrlKey || e.metaKey) window.open(href, "_blank");
    else push(href);
  };
}

// ---------------------------------------------------------------- markup (read-only rendering)
function inline(text: string): React.ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) => {
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) return <strong key={i}>{part.slice(2, -2)}</strong>;
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2)
      return (
        <code key={i} className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[0.85em] text-slate-800">
          {part.slice(1, -1)}
        </code>
      );
    return part;
  });
}

/** Renders the report markup (**bold**, `code`, - bullets, 1. lists, ``` blocks) the way it appears in the report. */
export function Markup({ text, className = "" }: { text?: string | null; className?: string }) {
  if (!text?.trim()) return <p className="text-sm italic text-slate-400">Not provided</p>;
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const out: React.ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim().startsWith("```")) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) code.push(lines[i++]);
      i++;
      out.push(
        <pre key={out.length} className="overflow-x-auto rounded-md bg-slate-900 p-3 font-mono text-xs text-slate-100">
          {code.join("\n")}
        </pre>,
      );
      continue;
    }
    const bullet = /^\s*[-*•]\s+(.*)$/;
    const numbered = /^\s*\d+[.)]\s+(.*)$/;
    if (bullet.test(line) || numbered.test(line)) {
      const re = bullet.test(line) ? bullet : numbered;
      const items: string[] = [];
      while (i < lines.length && re.test(lines[i])) items.push(re.exec(lines[i++])![1]);
      const List = re === bullet ? "ul" : "ol";
      out.push(
        <List key={out.length} className={`ml-5 space-y-1 ${re === bullet ? "list-disc" : "list-decimal"}`}>
          {items.map((t, j) => (
            <li key={j}>{inline(t)}</li>
          ))}
        </List>,
      );
      continue;
    }
    if (!line.trim()) {
      i++;
      continue;
    }
    const para: string[] = [];
    while (i < lines.length && lines[i].trim() && !lines[i].trim().startsWith("```") && !bullet.test(lines[i]) && !numbered.test(lines[i])) para.push(lines[i++]);
    out.push(
      <p key={out.length}>
        {para.map((p, j) => (
          <Fragment key={j}>
            {j > 0 && <br />}
            {inline(p)}
          </Fragment>
        ))}
      </p>,
    );
  }
  return <div className={`space-y-2 text-sm leading-relaxed text-slate-800 ${className}`}>{out}</div>;
}
