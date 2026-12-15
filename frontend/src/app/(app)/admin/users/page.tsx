"use client";

import { useCallback, useEffect, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { Plus } from "lucide-react";
import { useToast } from "@/components/feedback";
import { ErrorBox, Field, Modal, PageHeader, Spinner, formatDate } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { GLOBAL_ROLE_HELP, GLOBAL_ROLE_LABEL } from "@/lib/constants";
import type { Company, GlobalRole, User } from "@/lib/types";

type Draft = {
  full_name: string;
  username: string;
  email: string;
  employee_id: string;
  phone: string;
  organization: string;
  company_id: string;
  role: GlobalRole;
  active: boolean;
  password: string;
};

function UserModal({
  user,
  companies,
  onClose,
  onSaved,
}: {
  user: User | null;
  companies: Company[];
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const [v, setV] = useState<Draft>({
    full_name: user?.full_name ?? "",
    username: user?.username ?? "",
    email: user?.email ?? "",
    employee_id: user?.employee_id ?? "",
    phone: user?.phone ?? "",
    organization: user?.organization || "",
    company_id: user?.company_id ?? "",
    role: user?.role ?? "pentester",
    active: user?.active ?? true,
    password: "",
  });
  const [error, setError] = useState<string | null>(null);
  const set = <K extends keyof Draft>(k: K, value: Draft[K]) => setV({ ...v, [k]: value });

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const profile = {
      full_name: v.full_name,
      email: v.email || null,
      employee_id: v.employee_id.trim() || null,
      phone: v.phone.trim() || null,
      organization: v.organization.trim(),
      company_id: v.company_id || null,
    };
    try {
      if (user) {
        const json: Record<string, unknown> = { ...profile, role: v.role, active: v.active };
        if (v.password) json.password = v.password;
        await api(`/users/${user.id}`, { method: "PUT", json });
        onSaved(`User ${user.username} updated.${v.password ? " Existing sessions were signed out." : ""}`);
      } else {
        await api("/users", {
          method: "POST",
          json: { username: v.username, ...profile, role: v.role, password: v.password },
        });
        onSaved(`User ${v.username} created.`);
      }
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <Modal title={user ? `Edit ${user.username}` : "New user"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <ErrorBox message={error} />
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Username *" hint={user ? undefined : "Letters, digits, . _ - (min 3)"}>
            <input
              className="input"
              required
              minLength={3}
              maxLength={64}
              pattern="[A-Za-z0-9._\-]+"
              value={v.username}
              onChange={(e) => set("username", e.target.value)}
              disabled={!!user}
              autoComplete="off"
            />
          </Field>
          <Field label="Full name *">
            <input className="input" required maxLength={120} value={v.full_name} onChange={(e) => set("full_name", e.target.value)} />
          </Field>
          <Field label="Email">
            <input className="input" type="email" maxLength={200} value={v.email} onChange={(e) => set("email", e.target.value)} />
          </Field>
          <Field label="Employee ID" hint="Shown in report assessor/reviewer tables">
            <input className="input" maxLength={50} value={v.employee_id} onChange={(e) => set("employee_id", e.target.value)} />
          </Field>
          <Field label="Phone">
            <input className="input" type="tel" maxLength={50} value={v.phone} onChange={(e) => set("phone", e.target.value)} />
          </Field>
          <Field label="Organization" hint="Shown in report assessor/reviewer tables">
            <input className="input" maxLength={200} value={v.organization} onChange={(e) => set("organization", e.target.value)} />
          </Field>
          <Field label="Company" hint="Client company; used for the management dashboard">
            <select className="input" value={v.company_id} onChange={(e) => set("company_id", e.target.value)}>
              <option value="">— No company —</option>
              {companies.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Global role" hint={GLOBAL_ROLE_HELP[v.role]}>
            <select className="input" value={v.role} onChange={(e) => set("role", e.target.value as GlobalRole)}>
              <option value="pentester">Pentester</option>
              <option value="manager">Manager</option>
              <option value="developer">Developer</option>
              <option value="admin">Admin</option>
            </select>
          </Field>
          <Field label={user ? "Reset password" : "Password *"} hint="Minimum 10 characters">
            <input
              className="input"
              type="password"
              required={!user}
              minLength={10}
              maxLength={256}
              value={v.password}
              onChange={(e) => set("password", e.target.value)}
              autoComplete="new-password"
              placeholder={user ? "Leave blank to keep current" : ""}
            />
          </Field>
          {user && (
            <label className="flex items-center gap-2 self-center text-sm">
              <input type="checkbox" checked={v.active} onChange={(e) => set("active", e.target.checked)} />
              Active (inactive users cannot sign in)
            </label>
          )}
        </div>
        <div className="flex justify-end gap-2">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary">{user ? "Save" : "Create user"}</button>
        </div>
      </form>
    </Modal>
  );
}

export default function UsersPage() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState<User[] | null>(null);
  const [companies, setCompanies] = useState<Company[]>([]);
  const [error, setError] = useState<string | null>(null);
  const toast = useToast();
  const [editing, setEditing] = useState<User | "new" | null>(null);

  const load = useCallback(() => {
    api<User[]>("/users").then(setUsers).catch((e) => setError(errorMessage(e)));
    api<Company[]>("/companies").then(setCompanies).catch((e) => setError(errorMessage(e)));
  }, []);
  useEffect(load, [load]);

  if (me && me.role !== "admin") return <ErrorBox message="Administrator access required." />;

  return (
    <div>
      <PageHeader
        title="Users"
        subtitle="Local accounts. Developers belong to a client company; project access is granted per project from its Team tab."
        actions={
          <button className="btn btn-primary" onClick={() => setEditing("new")}>
            <Plus className="h-4 w-4" aria-hidden /> New user
          </button>
        }
      />
      <div className="mb-4">
        <ErrorBox message={error} />
      </div>
      {!users && !error && <Spinner />}
      {users && (
        <div className="card overflow-x-auto">
          <table className="table-base">
            <thead>
              <tr>
                <th>Username</th>
                <th>Name</th>
                <th>Email</th>
                <th>Company</th>
                <th>Role</th>
                <th>Status</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className={`row-link ${u.active ? "" : "text-slate-400"}`} onClick={(e) => !(e.target as Element).closest("button") && setEditing(u)}>
                  <td className="font-mono text-xs">{u.username}</td>
                  <td>{u.full_name}</td>
                  <td className="text-sm">{u.email || "—"}</td>
                  <td className="text-xs">{u.company_name || "—"}</td>
                  <td>
                    {u.role === "admin" ? (
                      <span className="rounded bg-slate-900 px-2 py-0.5 text-xs text-white">Admin</span>
                    ) : (
                      <span className="text-xs">{GLOBAL_ROLE_LABEL[u.role ?? "pentester"]}</span>
                    )}
                  </td>
                  <td className="text-xs">{u.active ? "Active" : "Inactive"}</td>
                  <td className="text-xs">{formatDate(u.created_at)}</td>
                  <td className="text-right">
                    <button className="btn btn-ghost" onClick={() => setEditing(u)}>
                      Edit
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && (
        <UserModal
          user={editing === "new" ? null : editing}
          companies={companies}
          onClose={() => setEditing(null)}
          onSaved={(msg) => {
            setEditing(null);
            toast.success(msg);
            load();
          }}
        />
      )}
    </div>
  );
}
