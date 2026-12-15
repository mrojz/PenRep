"use client";

import Link from "next/link";
import { SeverityBadge } from "@/components/ui";
import type { ChecklistControl, ControlSafety, ControlStatus } from "@/lib/types";

export const CONTROL_STATUS_LABEL: Record<ControlStatus, string> = {
  not_tested: "Not tested",
  pass: "Pass",
  fail: "Fail",
  na: "N/A",
};

export const CONTROL_STATUS_STYLE: Record<ControlStatus, string> = {
  not_tested: "bg-white text-slate-600 ring-slate-300",
  pass: "bg-green-600 text-white ring-green-600",
  fail: "bg-red-600 text-white ring-red-600",
  na: "bg-slate-500 text-white ring-slate-500",
};

const SAFETY_STYLE: Record<ControlSafety, string> = {
  passive: "bg-green-50 text-green-700 ring-green-200",
  active: "bg-amber-50 text-amber-700 ring-amber-200",
  intrusive: "bg-red-50 text-red-700 ring-red-200",
};

const SAFETY_HELP: Record<ControlSafety, string> = {
  passive: "Only observes normal traffic or files; safe to run at any time",
  active: "Sends crafted requests to the target",
  intrusive: "May change data, lock accounts or affect availability; agree with the owner first",
};

export function SafetyBadge({ safety }: { safety: ControlSafety }) {
  return (
    <span title={SAFETY_HELP[safety]} className={`whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset ${SAFETY_STYLE[safety]}`}>
      {safety}
    </span>
  );
}

function Block({ label, text }: { label: string; text?: string }) {
  if (!text?.trim()) return null;
  return (
    <div>
      <div className="text-xs font-semibold text-slate-600">{label}</div>
      <div className="mt-0.5 whitespace-pre-wrap text-sm text-slate-800">{text}</div>
    </div>
  );
}

function link(ref: string) {
  const m = ref.match(/https?:\/\/\S+/);
  if (!m) return ref;
  const label = ref.slice(0, m.index).replace(/[\s–-]+$/, "") || m[0];
  return (
    <a href={m[0]} target="_blank" rel="noreferrer" className="text-blue-700 hover:underline">
      {label}
    </a>
  );
}

/** Everything a tester (or the AI agent) needs to check one control. */
export function ControlDetails({ control }: { control: ChecklistControl }) {
  return (
    <div className="space-y-3">
      <Block label="Objective" text={control.objective} />
      <Block label="Applies when" text={control.applies_when} />
      <Block label="Preconditions" text={control.preconditions} />
      <Block label="Steps" text={control.steps} />
      <div className="grid gap-3 md:grid-cols-2">
        <Block label="Pass when" text={control.pass_criteria} />
        <Block label="Fail when" text={control.fail_criteria} />
      </div>
      <Block label="Evidence to capture" text={control.evidence} />
      {control.commands.length > 0 && (
        <div>
          <div className="text-xs font-semibold text-slate-600">Commands</div>
          <pre className="mt-1 overflow-x-auto rounded bg-slate-900 p-2 text-xs text-slate-100">{control.commands.join("\n")}</pre>
        </div>
      )}
      {control.tools.length > 0 && (
        <div className="text-sm">
          <span className="text-xs font-semibold text-slate-600">Tools: </span>
          {control.tools.join(", ")}
        </div>
      )}
      <div className="rounded border border-slate-200 bg-slate-50 p-2 text-sm">
        <span className="text-xs font-semibold text-slate-600">✨ AI agent ({control.ai.mode}): </span>
        <span className="whitespace-pre-wrap">{control.ai.how || "Manual check only."}</span>
      </div>
      {control.templates.length > 0 && (
        <div>
          <div className="text-xs font-semibold text-slate-600">Vulnerabilities raised on fail</div>
          <ul className="mt-1 space-y-1">
            {control.templates.map((t) => (
              <li key={t.id} className="flex items-center gap-2 text-sm">
                <SeverityBadge severity={t.severity} />
                <Link href={`/library?q=${encodeURIComponent(t.title)}`} className="hover:underline">
                  {t.title}
                </Link>
                {t.ai_draft && <span className="rounded bg-purple-50 px-1.5 text-[11px] text-purple-700 ring-1 ring-purple-200">✨ AI draft</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {control.references.length > 0 && (
        <div>
          <div className="text-xs font-semibold text-slate-600">References</div>
          <ul className="mt-1 list-disc pl-5 text-sm">
            {control.references.map((r) => (
              <li key={r}>{link(r)}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** Groups controls by section, keeping the checklist's section order. */
export function bySection<T extends { section: string }>(controls: T[], sections: string[]): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const s of sections) groups.set(s, []);
  for (const c of controls) {
    if (!groups.has(c.section)) groups.set(c.section, []);
    groups.get(c.section)!.push(c);
  }
  return [...groups.entries()].filter(([, cs]) => cs.length > 0);
}
