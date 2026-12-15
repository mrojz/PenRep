import { Minus, TrendingDown, TrendingUp } from "lucide-react";
import { SEVERITIES, SEVERITY_COLOR, SEVERITY_LABEL } from "@/lib/constants";
import type { ClientStats, ClientStatus, Severity } from "@/lib/types";

export const CLIENT_STATUS: Record<ClientStatus, { label: string; rule: string; dot: string; pill: string; text: string }> = {
  action: {
    label: "Action needed",
    rule: "A critical issue is open, or a critical/high fix is late",
    dot: "bg-red-600",
    pill: "bg-red-50 text-red-700 ring-red-200",
    text: "text-red-700",
  },
  watch: {
    label: "Watch",
    rule: "A high issue is open, or a fix is late",
    dot: "bg-amber-500",
    pill: "bg-amber-50 text-amber-800 ring-amber-200",
    text: "text-amber-700",
  },
  ok: {
    label: "On track",
    rule: "Nothing serious open and nothing late",
    dot: "bg-emerald-600",
    pill: "bg-emerald-50 text-emerald-700 ring-emerald-200",
    text: "text-emerald-700",
  },
};

export function StatusPill({ status }: { status: ClientStatus }) {
  const s = CLIENT_STATUS[status];
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold ring-1 ring-inset ${s.pill}`} title={s.rule}>
      <span className={`h-2 w-2 rounded-full ${s.dot}`} aria-hidden />
      {s.label}
    </span>
  );
}

export function needsAttention(c: Pick<ClientStats, "status">) {
  return c.status !== "ok";
}

function plural(n: number, word: string) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function joinAnd(parts: string[]) {
  return parts.length <= 1 ? parts.join("") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/** One plain-English sentence a manager can read without decoding a table. */
export function postureSentence(c: ClientStats) {
  if (c.open_total === 0) {
    return c.project_count === 0 ? "No projects assessed yet." : "No open issues. Everything reported so far has been resolved.";
  }
  const serious = joinAnd(
    (["critical", "high"] as Severity[]).filter((s) => c.open_by_severity[s] > 0).map((s) => `${c.open_by_severity[s]} ${SEVERITY_LABEL[s].toLowerCase()}`),
  );
  const open = `${plural(c.open_total, "open issue")}${serious ? `, including ${serious}` : ""}`;
  const late =
    c.overdue > 0
      ? `${c.overdue === 1 ? "1 is" : `${c.overdue} are`} past the agreed fix date${c.oldest_overdue_days ? ` (the oldest by ${plural(c.oldest_overdue_days, "day")})` : ""}`
      : "none are past the agreed fix date";
  return `${open}; ${late}.`;
}

export function onTimeRate(fixedOnTime: number, fixedWithDue: number) {
  return fixedWithDue > 0 ? Math.round((fixedOnTime / fixedWithDue) * 100) : null;
}

export function rateTone(rate: number | null) {
  if (rate === null) return "text-slate-400";
  if (rate >= 80) return "text-emerald-700";
  if (rate >= 50) return "text-amber-700";
  return "text-red-700";
}

export function SeverityBar({ counts, total }: { counts: Record<Severity, number>; total: number }) {
  const present = SEVERITIES.filter((s) => counts[s] > 0);
  if (total === 0) return <div className="h-2.5 rounded-full bg-emerald-100" aria-label="No open issues" />;
  return (
    <div>
      <div className="flex h-2.5 overflow-hidden rounded-full bg-slate-100" role="img" aria-label={present.map((s) => `${counts[s]} ${SEVERITY_LABEL[s]}`).join(", ")}>
        {present.map((s) => (
          <span key={s} style={{ width: `${(counts[s] / total) * 100}%`, backgroundColor: SEVERITY_COLOR[s] }} />
        ))}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-600">
        {present.map((s) => (
          <span key={s} className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: SEVERITY_COLOR[s] }} aria-hidden />
            {counts[s]} {SEVERITY_LABEL[s].toLowerCase()}
          </span>
        ))}
      </div>
    </div>
  );
}

export function Trend({ found, fixed, days }: { found: number; fixed: number; days: number }) {
  let icon = <Minus className="h-4 w-4 text-slate-400" aria-hidden />;
  let verdict = "No activity";
  let tone = "text-slate-500";
  if (found || fixed) {
    if (fixed >= found) {
      icon = <TrendingDown className="h-4 w-4 text-emerald-600" aria-hidden />;
      verdict = "Backlog shrinking";
      tone = "text-emerald-700";
    } else {
      icon = <TrendingUp className="h-4 w-4 text-amber-600" aria-hidden />;
      verdict = "Backlog growing";
      tone = "text-amber-700";
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
      {icon}
      <span className={`font-medium ${tone}`}>{verdict}</span>
      <span className="text-slate-500">
        · last {days} days: {found} reported, {fixed} fixed
      </span>
    </div>
  );
}

export function Metric({ label, value, hint, tone = "text-slate-900" }: { label: string; value: React.ReactNode; hint?: string; tone?: string }) {
  return (
    <div className="px-4 py-3">
      <dt className="text-xs text-slate-500">{label}</dt>
      <dd className={`mt-0.5 text-xl font-semibold ${tone}`}>{value}</dd>
      {hint && <dd className="text-xs text-slate-500">{hint}</dd>}
    </div>
  );
}
