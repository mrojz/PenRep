"use client";

import { useEffect, useState } from "react";
import { Field } from "./ui";
import { api } from "@/lib/api";
import { MARKUP_HINT, PROJECT_STATUS_LABEL, PROJECT_TYPE_LABEL } from "@/lib/constants";
import type { Company, ProjectStatus, ProjectType } from "@/lib/types";

export interface ProjectFormValues {
  name: string;
  code: string;
  company_id: string;
  business_unit: string;
  project_type: ProjectType;
  status: ProjectStatus;
  start_date: string;
  end_date: string;
  description: string;
  scope: string;
  out_of_scope: string;
  methodology: string;
}

export const EMPTY_PROJECT: ProjectFormValues = {
  name: "",
  code: "",
  company_id: "",
  business_unit: "",
  project_type: "web",
  status: "planned",
  start_date: "",
  end_date: "",
  description: "",
  scope: "",
  out_of_scope: "",
  methodology: "",
};

export function toPayload(v: ProjectFormValues, includeManaged: boolean) {
  const payload: Record<string, unknown> = {
    business_unit: v.business_unit || null,
    project_type: v.project_type,
    status: v.status,
    start_date: v.start_date || null,
    end_date: v.end_date || null,
    description: v.description,
    scope: v.scope,
    out_of_scope: v.out_of_scope,
    methodology: v.methodology,
  };
  if (includeManaged) {
    payload.name = v.name.trim();
    payload.code = v.code.trim() || null;
    payload.company_id = v.company_id || null;
  }
  return payload;
}

export function ProjectForm({
  values,
  onChange,
  canManage,
  canEditMeta,
}: {
  values: ProjectFormValues;
  onChange: (v: ProjectFormValues) => void;
  canManage: boolean;
  canEditMeta: boolean;
}) {
  const [companies, setCompanies] = useState<Company[]>([]);
  const set = <K extends keyof ProjectFormValues>(key: K, value: ProjectFormValues[K]) => onChange({ ...values, [key]: value });

  useEffect(() => {
    api<Company[]>("/companies").then(setCompanies).catch(() => undefined);
  }, []);

  return (
    <div className="grid gap-4 md:grid-cols-6">
      <Field label="Project name *" className="md:col-span-4">
        <input className="input" value={values.name} onChange={(e) => set("name", e.target.value)} disabled={!canManage} required />
      </Field>
      <Field label="Code" hint="Used as finding prefix, e.g. WEB25-001" className="md:col-span-2">
        <input
          className="input uppercase"
          value={values.code}
          maxLength={20}
          pattern="[A-Za-z0-9_\-]*"
          onChange={(e) => set("code", e.target.value.toUpperCase())}
          disabled={!canManage}
        />
      </Field>
      <Field label="Client company" className="md:col-span-2">
        <select
          className="input"
          value={values.company_id}
          onChange={(e) => set("company_id", e.target.value)}
          disabled={!canManage}
        >
          <option value="">— No company —</option>
          {companies
            .filter((c) => c.active || c.id === values.company_id)
            .map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
        </select>
      </Field>
      <Field label="Business unit / System owner" className="md:col-span-2">
        <input className="input" value={values.business_unit} onChange={(e) => set("business_unit", e.target.value)} disabled={!canEditMeta} />
      </Field>
      <Field label="Assessment type" className="md:col-span-2">
        <select className="input" value={values.project_type} onChange={(e) => set("project_type", e.target.value as ProjectType)} disabled={!canEditMeta}>
          {Object.entries(PROJECT_TYPE_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Status" className="md:col-span-2">
        <select className="input" value={values.status} onChange={(e) => set("status", e.target.value as ProjectStatus)} disabled={!canEditMeta}>
          {Object.entries(PROJECT_STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </Field>
      <Field label="Start date" className="md:col-span-3">
        <input type="date" className="input" value={values.start_date} onChange={(e) => set("start_date", e.target.value)} disabled={!canEditMeta} />
      </Field>
      <Field label="End date" className="md:col-span-3">
        <input type="date" className="input" value={values.end_date} onChange={(e) => set("end_date", e.target.value)} disabled={!canEditMeta} />
      </Field>
      <Field label="Background / description" hint={MARKUP_HINT} className="md:col-span-6">
        <textarea className="input" rows={3} value={values.description} onChange={(e) => set("description", e.target.value)} disabled={!canEditMeta} />
      </Field>
      <Field label="In scope" className="md:col-span-3">
        <textarea className="input font-mono text-xs" rows={5} value={values.scope} onChange={(e) => set("scope", e.target.value)} disabled={!canEditMeta} />
      </Field>
      <Field label="Out of scope" className="md:col-span-3">
        <textarea
          className="input font-mono text-xs"
          rows={5}
          value={values.out_of_scope}
          onChange={(e) => set("out_of_scope", e.target.value)}
          disabled={!canEditMeta}
        />
      </Field>
      <Field label="Methodology" hint="e.g. OWASP WSTG, PTES, NIST SP 800-115" className="md:col-span-6">
        <textarea className="input" rows={3} value={values.methodology} onChange={(e) => set("methodology", e.target.value)} disabled={!canEditMeta} />
      </Field>
    </div>
  );
}
