"use client";

import { BookOpen } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import {
  ASSET_TYPES,
  ASSET_TYPE_LABEL,
  CATEGORIES_BY_ASSET,
  CATEGORY_LIST_NAME,
  FINDING_STATUS_LABEL,
  MARKUP_HINT,
  SEVERITIES,
  SEVERITY_LABEL,
} from "@/lib/constants";
import type { AssetType, Finding, FindingStatus, Severity, Template } from "@/lib/types";
import { AI_FIELD_ORDER, AiPromptBar, AiReviewBar, FieldSuggestion, SuggestReferencesButton, useAiEnabled, type AiField, type AiResult } from "./AiAssistant";
import { CvssCalculator } from "./CvssCalculator";
import { Field, LinesInput, Modal, SeverityBadge, cleanLines } from "./ui";

export interface FindingFormValues {
  title: string;
  asset_type: AssetType;
  severity: Severity;
  cvss_vector: string | null;
  status: FindingStatus;
  category: string;
  exploitability: string;
  affected_assets: string[];
  description: string;
  impact: string;
  steps_to_reproduce: string;
  recommendation: string;
  references: string[];
  due_date: string;
  template_id: string | null;
}

export const EMPTY_FINDING: FindingFormValues = {
  title: "",
  asset_type: "web",
  severity: "medium",
  cvss_vector: null,
  status: "open",
  category: "",
  exploitability: "",
  affected_assets: [],
  description: "",
  impact: "",
  steps_to_reproduce: "",
  recommendation: "",
  references: [],
  due_date: "",
  template_id: null,
};

export function findingToForm(f: Finding): FindingFormValues {
  return {
    title: f.title,
    asset_type: f.asset_type ?? "other",
    severity: f.severity,
    cvss_vector: f.cvss_vector,
    status: f.status,
    category: f.category ?? "",
    exploitability: f.exploitability ?? "",
    affected_assets: f.affected_assets ?? [],
    description: f.description ?? "",
    impact: f.impact ?? "",
    steps_to_reproduce: f.steps_to_reproduce ?? "",
    recommendation: f.recommendation ?? "",
    references: f.references ?? [],
    due_date: f.due_date ?? "",
    template_id: null,
  };
}

export function findingPayload(v: FindingFormValues, isNew: boolean) {
  const payload: Record<string, unknown> = {
    title: v.title.trim(),
    asset_type: v.asset_type,
    severity: v.severity,
    cvss_vector: v.cvss_vector?.trim() || null,
    status: v.status,
    category: v.category.trim() || null,
    exploitability: v.exploitability.trim() || null,
    affected_assets: cleanLines(v.affected_assets),
    description: v.description,
    impact: v.impact,
    steps_to_reproduce: v.steps_to_reproduce,
    recommendation: v.recommendation,
    references: cleanLines(v.references),
    due_date: v.due_date || null,
  };
  if (isNew && v.template_id) payload.template_id = v.template_id;
  return payload;
}

const ALL_LISTED = new Set(Object.values(CATEGORIES_BY_ASSET).flat());
const CUSTOM = "__custom__";

/** Category: the OWASP list matching the asset type, plus a free-text "Custom…" option. */
function CategoryInput({
  assetType,
  value,
  onChange,
  disabled,
}: {
  assetType: AssetType;
  value: string;
  onChange: (v: string) => void;
  disabled?: boolean;
}) {
  const options = CATEGORIES_BY_ASSET[assetType];
  const [customMode, setCustomMode] = useState(false);
  if (options.length === 0) {
    return <input className="input" maxLength={120} value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} placeholder="e.g. Network segmentation" />;
  }
  const custom = customMode || (value !== "" && !options.includes(value));
  return (
    <div className="flex gap-2">
      <select
        className="input"
        value={custom ? CUSTOM : value}
        disabled={disabled}
        onChange={(e) => {
          if (e.target.value === CUSTOM) {
            setCustomMode(true);
            if (options.includes(value)) onChange("");
          } else {
            setCustomMode(false);
            onChange(e.target.value);
          }
        }}
      >
        <option value="">— Select ({CATEGORY_LIST_NAME[assetType]}) —</option>
        {options.map((c) => (
          <option key={c} value={c}>
            {c}
          </option>
        ))}
        <option value={CUSTOM}>Custom…</option>
      </select>
      {custom && (
        <input className="input" maxLength={120} value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} placeholder="Custom category" autoFocus={customMode} />
      )}
    </div>
  );
}

function TemplatePicker({ onPick, onClose }: { onPick: (t: Template) => void; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [items, setItems] = useState<Template[] | null>(null);

  useEffect(() => {
    const t = setTimeout(() => {
      api<Template[]>(`/library${q ? `?q=${encodeURIComponent(q)}` : ""}`).then(setItems).catch(() => setItems([]));
    }, 200);
    return () => clearTimeout(t);
  }, [q]);

  return (
    <Modal title="Use a library template" onClose={onClose}>
      <input className="input mb-3" placeholder="Search templates…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
      <div className="max-h-[60vh] divide-y divide-slate-100 overflow-y-auto">
        {items === null && <div className="p-3 text-sm text-slate-500">Loading…</div>}
        {items?.length === 0 && <div className="p-3 text-sm text-slate-500">No templates found.</div>}
        {items?.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => onPick(t)}
            className="flex w-full items-center justify-between gap-3 px-2 py-2 text-left hover:bg-slate-50"
          >
            <span>
              <span className="font-medium">{t.title}</span>
              {t.category && <span className="ml-2 text-xs text-slate-500">{t.category}</span>}
            </span>
            <SeverityBadge severity={t.severity} score={t.cvss_score} />
          </button>
        ))}
      </div>
    </Modal>
  );
}

export function FindingForm({
  values,
  onChange,
  isNew,
  disabled,
  initialStatus,
}: {
  values: FindingFormValues;
  onChange: (v: FindingFormValues) => void;
  isNew: boolean;
  disabled?: boolean;
  /** Saved status; "Closed" is only listed when the finding already is closed (closing needs a Fixed retest). */
  initialStatus?: FindingStatus;
}) {
  const [picking, setPicking] = useState(false);
  const [ai, setAi] = useState<AiResult | null>(null);
  const aiEnabled = useAiEnabled() && !disabled;
  const set = <K extends keyof FindingFormValues>(key: K, value: FindingFormValues[K]) => onChange({ ...values, [key]: value });

  function setAssetType(t: AssetType) {
    // a category from another type's OWASP list no longer applies
    const stale = ALL_LISTED.has(values.category) && !CATEGORIES_BY_ASSET[t].includes(values.category);
    onChange({ ...values, asset_type: t, category: stale ? "" : values.category });
  }

  function applyTemplate(t: Template) {
    onChange({
      ...values,
      template_id: t.id,
      title: t.title,
      severity: t.severity,
      cvss_vector: t.cvss_vector ?? null,
      category: t.category ?? "",
      description: t.description ?? "",
      impact: t.impact ?? "",
      recommendation: t.recommendation ?? "",
      references: t.references ?? [],
    });
    setPicking(false);
  }

  function resolve(fields: AiField[], accept: boolean) {
    if (!ai) return;
    const remaining = { ...ai.suggestions };
    const patch: Partial<FindingFormValues> = {};
    for (const f of fields) {
      if (accept && f in remaining) Object.assign(patch, { [f]: remaining[f] });
      delete remaining[f];
    }
    if (accept) onChange({ ...values, ...patch });
    setAi(AI_FIELD_ORDER.some((f) => f in remaining) ? { ...ai, suggestions: remaining } : null);
  }

  /** Inline suggestion for one field; the CVSS vector carries its derived severity with it. */
  function suggestion(field: AiField): ReactNode {
    if (!ai || !(field in ai.suggestions)) return null;
    const linked: AiField[] = field === "cvss_vector" && "severity" in ai.suggestions ? ["cvss_vector", "severity"] : [field];
    return (
      <FieldSuggestion
        field={field}
        current={values[field]}
        suggested={ai.suggestions[field]}
        onAccept={() => resolve(linked, true)}
        onReject={() => resolve(linked, false)}
      />
    );
  }

  return (
    <div className="space-y-4">
      {isNew && !disabled && (
        <div className="flex items-center justify-between rounded-md bg-slate-50 px-4 py-3 text-sm">
          <span className="text-slate-600">
            {values.template_id ? "Prefilled from the findings library — adjust as needed." : "Start from a findings library template to save time."}
          </span>
          <button type="button" className="btn btn-secondary" onClick={() => setPicking(true)}>
            <BookOpen className="h-4 w-4" aria-hidden /> Use template
          </button>
        </div>
      )}
      {picking && <TemplatePicker onPick={applyTemplate} onClose={() => setPicking(false)} />}
      {aiEnabled && <AiPromptBar values={values} onResult={(r) => setAi(AI_FIELD_ORDER.some((f) => f in r.suggestions) ? r : null)} />}
      {ai && <AiReviewBar result={ai} onAcceptAll={() => resolve(AI_FIELD_ORDER, true)} onRejectAll={() => setAi(null)} />}

      <div>
        <Field label="Title *">
          <input className="input" required maxLength={300} value={values.title} onChange={(e) => set("title", e.target.value)} disabled={disabled} />
        </Field>
        {suggestion("title")}
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <Field label="Affected asset type *">
            <select className="input" value={values.asset_type} onChange={(e) => setAssetType(e.target.value as AssetType)} disabled={disabled}>
              {ASSET_TYPES.map((t) => (
                <option key={t} value={t}>
                  {ASSET_TYPE_LABEL[t]}
                </option>
              ))}
            </select>
          </Field>
          {suggestion("asset_type")}
        </div>
        <div className="sm:col-span-2">
          <Field label="Category" hint={CATEGORY_LIST_NAME[values.asset_type] ? `${CATEGORY_LIST_NAME[values.asset_type]} for the selected asset type` : undefined}>
            <CategoryInput assetType={values.asset_type} value={values.category} onChange={(v) => set("category", v)} disabled={disabled} />
          </Field>
          {suggestion("category")}
        </div>
        <Field label="Due date" hint={isNew ? "Leave blank to apply the SLA for the severity" : undefined}>
          <input type="date" className="input" value={values.due_date} onChange={(e) => set("due_date", e.target.value)} disabled={disabled} />
        </Field>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <Field label="Severity *">
            <select className="input" value={values.severity} onChange={(e) => set("severity", e.target.value as Severity)} disabled={disabled}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {SEVERITY_LABEL[s]}
                </option>
              ))}
            </select>
          </Field>
          {!(ai && "cvss_vector" in ai.suggestions) && suggestion("severity")}
        </div>
        <Field label="Status" hint={initialStatus === "closed" ? undefined : "To close, record a “Fixed” retest."}>
          <select className="input" value={values.status} onChange={(e) => set("status", e.target.value as FindingStatus)} disabled={disabled}>
            {Object.entries(FINDING_STATUS_LABEL)
              .filter(([k]) => k !== "closed" || initialStatus === "closed")
              .map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </Field>
        <div className="sm:col-span-2">
          <Field label="Ease of exploitation" hint="Leave blank to derive it from the CVSS vector">
            <input className="input" maxLength={200} value={values.exploitability} onChange={(e) => set("exploitability", e.target.value)} disabled={disabled} placeholder="e.g. Easy, as the endpoint is reachable without authentication." />
          </Field>
          {suggestion("exploitability")}
        </div>
      </div>

      <div>
        <CvssCalculator
          vector={values.cvss_vector}
          disabled={disabled}
          onChange={(vector, suggested) => onChange({ ...values, cvss_vector: vector, severity: suggested ?? values.severity })}
        />
        {suggestion("cvss_vector")}
        {ai && "cvss_vector" in ai.suggestions && "severity" in ai.suggestions && (
          <p className="mt-1 text-xs text-violet-700">Accepting the vector also sets severity to {SEVERITY_LABEL[ai.suggestions.severity as Severity]}.</p>
        )}
      </div>

      <div>
        <Field label="Affected assets" hint="One per line (URL, host, endpoint, package name…). Use “System name | URL” to name the application.">
          <LinesInput value={values.affected_assets} onChange={(v) => set("affected_assets", v)} disabled={disabled} rows={3} />
        </Field>
        {suggestion("affected_assets")}
      </div>

      {(
        [
          ["description", "Description", 6],
          ["impact", "Impact", 4],
          ["steps_to_reproduce", "Steps to reproduce", 6],
          ["recommendation", "Recommendation", 5],
        ] as const
      ).map(([key, label, rows]) => (
        <div key={key}>
          <Field label={label} hint={MARKUP_HINT}>
            <textarea className="input" rows={rows} value={values[key]} onChange={(e) => set(key, e.target.value)} disabled={disabled} />
          </Field>
          {suggestion(key)}
        </div>
      ))}

      <div>
        <div className="mb-1 flex items-center justify-between gap-2">
          <span className="label mb-0">References</span>
          {aiEnabled && <SuggestReferencesButton values={values} onChange={onChange} />}
        </div>
        <LinesInput value={values.references} onChange={(v) => set("references", v)} disabled={disabled} />
        <span className="mt-1 block text-xs text-slate-500">One per line, 2–3 items, e.g. “CWE-209 – Error Message Containing Sensitive Information – https://cwe.mitre.org/…”</span>
        {suggestion("references")}
      </div>
    </div>
  );
}
