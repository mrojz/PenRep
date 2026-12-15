"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { EMPTY_PROJECT, ProjectForm, toPayload } from "@/components/ProjectForm";
import { useNavigationGuard, useUnsavedChanges } from "@/components/feedback";
import { Breadcrumbs, ErrorBox, PageHeader } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { Project } from "@/lib/types";

export default function NewProjectPage() {
  const router = useRouter();
  const [values, setValues] = useState(EMPTY_PROJECT);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useUnsavedChanges("new-project", !busy && JSON.stringify(values) !== JSON.stringify(EMPTY_PROJECT));
  const guard = useNavigationGuard();

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const project = await api<Project>("/projects", { json: toPayload(values, true) });
      router.push(`/projects/${project.id}?tab=team`);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit}>
      <Breadcrumbs items={[{ label: "Projects", href: "/projects" }, { label: "New project" }]} />
      <PageHeader
        title="New project"
        subtitle="You will be added as the project lead. Add team members and an optional project manager next."
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => void guard(() => router.push("/projects"))}>
              Cancel
            </button>
            <button className="btn btn-primary" disabled={busy}>
              {busy ? "Creating…" : "Create project"}
            </button>
          </>
        }
      />
      <ErrorBox message={error} />
      <div className="card mt-4 p-5">
        <ProjectForm values={values} onChange={setValues} canManage canEditMeta />
      </div>
    </form>
  );
}
