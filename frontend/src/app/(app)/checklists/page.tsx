"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { ChecklistSummary } from "@/lib/types";

export default function ChecklistsPage() {
  const [items, setItems] = useState<ChecklistSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api<ChecklistSummary[]>("/checklists").then(setItems).catch((e) => setError(errorMessage(e)));
  }, []);

  return (
    <div>
      <PageHeader
        title="Checklists"
        subtitle="Controls to check per asset type. Enable them on a project from its Checklist tab."
      />
      <ErrorBox message={error} />
      {!items && !error && <Spinner />}
      {items && items.length === 0 && <EmptyState>No checklists yet. Restart the backend to load the built-in ones.</EmptyState>}
      <div className="grid gap-4 md:grid-cols-2">
        {(items ?? []).map((c) => (
          <Link key={c.id} href={`/checklists/${c.id}`} className="card block p-5 hover:border-slate-400">
            <div className="flex items-start justify-between gap-3">
              <h2 className="text-lg font-semibold">{c.name}</h2>
              <span className="rounded bg-slate-100 px-2 py-0.5 text-xs">{c.asset_type}</span>
            </div>
            <p className="mt-1 text-sm text-slate-600">{c.description}</p>
            <div className="mt-3 flex flex-wrap gap-3 text-xs text-slate-500">
              <span>{c.control_count} controls</span>
              <span>{c.sections.length} sections</span>
              {c.version && <span>v{c.version}</span>}
              {c.unreviewed > 0 && (
                <span className="rounded bg-amber-50 px-1.5 text-amber-700 ring-1 ring-amber-200">{c.unreviewed} not yet reviewed</span>
              )}
            </div>
          </Link>
        ))}
      </div>
    </div>
  );
}
