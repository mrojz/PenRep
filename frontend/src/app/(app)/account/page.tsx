"use client";

import { useState } from "react";
import ApiTokens from "@/components/ApiTokens";
import { useAuth } from "@/components/AuthProvider";
import { useToast, useUnsavedChanges } from "@/components/feedback";
import { ErrorBox, Field, PageHeader } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { GLOBAL_ROLE_LABEL } from "@/lib/constants";
import type { User } from "@/lib/types";

const profileValues = (user: User | null) => ({
  full_name: user?.full_name ?? "",
  email: user?.email ?? "",
  employee_id: user?.employee_id ?? "",
  phone: user?.phone ?? "",
  organization: user?.organization || "",
});

function ProfileForm() {
  const { user, setUser } = useAuth();
  const toast = useToast();
  const [v, setV] = useState(() => profileValues(user));
  const [error, setError] = useState<string | null>(null);
  useUnsavedChanges("profile", JSON.stringify(v) !== JSON.stringify(profileValues(user)));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const updated = await api<User>("/auth/me", {
        method: "PUT",
        json: {
          full_name: v.full_name.trim(),
          email: v.email.trim() || null,
          employee_id: v.employee_id.trim() || null,
          phone: v.phone.trim() || null,
          organization: v.organization.trim(),
        },
      });
      setUser(updated);
      setV(profileValues(updated));
      toast.success("Profile saved");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <form onSubmit={submit} className="card space-y-4 p-5">
      <div>
        <h2 className="font-semibold">Profile</h2>
        <p className="text-sm text-slate-500">Your details appear in the assessor and reviewer tables of generated reports.</p>
      </div>
      <ErrorBox message={error} />
      <Field label="Full name">
        <input className="input" required maxLength={120} value={v.full_name} onChange={(e) => setV({ ...v, full_name: e.target.value })} />
      </Field>
      <Field label="Email">
        <input className="input" type="email" maxLength={200} value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Employee ID">
          <input className="input" maxLength={50} value={v.employee_id} onChange={(e) => setV({ ...v, employee_id: e.target.value })} />
        </Field>
        <Field label="Phone">
          <input className="input" type="tel" maxLength={50} value={v.phone} onChange={(e) => setV({ ...v, phone: e.target.value })} />
        </Field>
      </div>
      <Field label="Organization">
        <input className="input" maxLength={200} value={v.organization} onChange={(e) => setV({ ...v, organization: e.target.value })} />
      </Field>
      <div className="flex justify-end">
        <button className="btn btn-primary">Save profile</button>
      </div>
    </form>
  );
}

export default function AccountPage() {
  const { user } = useAuth();
  const toast = useToast();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (next !== confirm) return setError("New passwords do not match.");
    try {
      await api("/auth/change-password", { method: "POST", json: { current_password: current, new_password: next } });
      setCurrent("");
      setNext("");
      setConfirm("");
      toast.success("Password changed. Other sessions have been signed out.");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="max-w-4xl space-y-4">
      <div className="max-w-lg space-y-4">
        <PageHeader title="My account" subtitle={user ? `${user.full_name} (@${user.username}) · ${GLOBAL_ROLE_LABEL[user.role ?? "pentester"]}` : undefined} />
        <ProfileForm key={user?.id ?? "none"} />
        <form onSubmit={submit} className="card space-y-4 p-5">
          <h2 className="font-semibold">Change password</h2>
          <ErrorBox message={error} />
          <Field label="Current password">
            <input className="input" type="password" required value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" />
          </Field>
          <Field label="New password" hint="Minimum 10 characters">
            <input className="input" type="password" required minLength={10} maxLength={256} value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" />
          </Field>
          <Field label="Confirm new password">
            <input className="input" type="password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" />
          </Field>
          <div className="flex justify-end">
            <button className="btn btn-primary">Change password</button>
          </div>
        </form>
      </div>
      {user?.role !== "developer" && <ApiTokens />}
    </div>
  );
}
