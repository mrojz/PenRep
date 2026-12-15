"use client";

import Link from "next/link";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { EMPTY_FINDING, FindingForm, findingPayload } from "@/components/FindingForm";
import { useUnsavedChanges } from "@/components/feedback";
import { Breadcrumbs, ErrorBox, PageHeader, Spinner } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { ASSET_TYPES, assetTypeForProject } from "@/lib/constants";
import type { AssetType, Finding, Project, Template } from "@/lib/types";

export default function NewFindingPage() {
  return (
    <Suspense fallback={<Spinner />}>
      <NewFinding />
    </Suspense>
  );
}

function NewFinding() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const params = useSearchParams();
  const templateId = params.get("template");
  const category = params.get("category");
  const checklistId = params.get("checklist_id");
  const controlId = params.get("control_id");
  const assetParam = params.get("asset_type") as AssetType | null;
  const assetType = assetParam && ASSET_TYPES.includes(assetParam) ? assetParam : null;
  const [project, setProject] = useState<Project | null>(null);
  const [values, setValues] = useState(EMPTY_FINDING);
  const [baseline, setBaseline] = useState(EMPTY_FINDING);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useUnsavedChanges("new-finding", !busy && !!project && JSON.stringify(values) !== JSON.stringify(baseline));

  useEffect(() => {
    // ?template=&category=&asset_type= prefill the form (used by the project's Checklist tab when a control fails)
    Promise.all([api<Project>(`/projects/${id}`), templateId ? api<Template>(`/library/${templateId}`) : Promise.resolve(null)])
      .then(([p, t]) => {
        setProject(p);
        const prefill = (v: typeof EMPTY_FINDING) => ({
          ...v,
          asset_type: assetType || assetTypeForProject(p.project_type),
          ...(t && {
            template_id: t.id,
            title: t.title,
            severity: t.severity,
            cvss_vector: t.cvss_vector ?? null,
            category: category || t.category || "",
            description: t.description ?? "",
            impact: t.impact ?? "",
            recommendation: t.recommendation ?? "",
            references: t.references ?? [],
          }),
        });
        setValues(prefill);
        setBaseline(prefill);
      })
      .catch((e) => setError(errorMessage(e)));
  }, [id, templateId, category, assetType]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = { ...findingPayload(values, true), ...(checklistId && controlId ? { checklist_id: checklistId, control_id: controlId } : {}) };
      const f = await api<Finding>(`/projects/${id}/findings`, { method: "POST", json: payload });
      router.push(`/findings/${f.id}?created=1`);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  if (!project) return error ? <ErrorBox message={error} /> : <Spinner />;

  return (
    <form onSubmit={submit}>
      <Breadcrumbs
        items={[
          { label: "Projects", href: "/projects" },
          { label: project.name, href: `/projects/${id}` },
          { label: "New finding" },
        ]}
      />
      <PageHeader
        title="New finding"
        subtitle={
          controlId
            ? `Raised from checklist control ${controlId}; it stays linked to that control. Evidence can be added after the finding is created.`
            : "Evidence can be added after the finding is created."
        }
      />
      <div className="card space-y-4 p-5">
        <ErrorBox message={error} />
        <FindingForm values={values} onChange={setValues} isNew disabled={!project.access.can_test} />
        <div className="flex justify-end gap-2">
          <Link href={`/projects/${id}`} className="btn btn-secondary">
            Cancel
          </Link>
          <button className="btn btn-primary" disabled={busy || !project.access.can_test}>
            {busy ? "Creating…" : "Create finding"}
          </button>
        </div>
      </div>
    </form>
  );
}
