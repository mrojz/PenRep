"use client";

import { useState } from "react";
import { ErrorBox, Field, Modal } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { Company } from "@/lib/types";

export function CompanyModal({
  company,
  onClose,
  onSaved,
}: {
  company: Company | null;
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const [name, setName] = useState(company?.name ?? "");
  const [code, setCode] = useState(company?.code ?? "");
  const [active, setActive] = useState(company?.active ?? true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (company) {
        await api(`/companies/${company.id}`, { method: "PUT", json: { name, code: code || null, active } });
        onSaved(`Company ${name} updated.`);
      } else {
        await api("/companies", { method: "POST", json: { name, code: code || null, active } });
        onSaved(`Company ${name} created.`);
      }
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <Modal title={company ? `Edit ${company.name}` : "New company"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <ErrorBox message={error} />
        <Field label="Company name *">
          <input className="input" required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Short code" hint="Optional, e.g. ACME">
          <input
            className="input"
            maxLength={20}
            pattern="[A-Za-z0-9_\-]*"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
          Active
        </label>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy}>
            {busy ? "Saving…" : company ? "Save" : "Create company"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
