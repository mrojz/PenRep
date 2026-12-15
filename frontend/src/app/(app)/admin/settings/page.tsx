"use client";

import { useEffect, useRef, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { useConfirm, useToast, useUnsavedChanges } from "@/components/feedback";
import { ErrorBox, Field, PageHeader, Spinner } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { SEVERITIES, SEVERITY_LABEL } from "@/lib/constants";
import type { Settings } from "@/lib/types";

const PLACEHOLDERS = [
  "organization",
  "team",
  "classification",
  "project_name",
  "project_code",
  "business_unit",
  "project_type",
  "start_date",
  "end_date",
  "version",
  "date",
  "project_manager",
];

export default function SettingsPage() {
  const { user } = useAuth();
  const [s, setS] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const toast = useToast();
  const confirm = useConfirm();
  const [baseline, setBaseline] = useState("");
  const [apiKey, setApiKey] = useState<string | null>(null); // null = leave the stored key unchanged
  const [aiModels, setAiModels] = useState<{ id: string; name: string }[]>([]);
  const [aiTest, setAiTest] = useState<{ ok: boolean; text: string } | null>(null);
  const [aiTesting, setAiTesting] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  useUnsavedChanges("settings", !!s && (JSON.stringify(s) !== baseline || apiKey !== null));

  useEffect(() => {
    api<Settings>("/settings")
      .then((st) => {
        setS(st);
        setBaseline(JSON.stringify(st));
        // quietly load the model list when the server default or a saved key is already configured
        if (!st.ai_provider || st.has_ai_api_key) {
          api<{ models: { id: string; name: string }[] }>("/settings/ai/test", {
            json: { ai_provider: st.ai_provider, ai_base_url: st.ai_base_url, ai_model: st.ai_model },
          })
            .then((r) => setAiModels(r.models))
            .catch(() => {});
        }
      })
      .catch((e) => setError(errorMessage(e)));
  }, []);

  if (user && user.role !== "admin") return <ErrorBox message="Administrator access required." />;
  if (!s) return error ? <ErrorBox message={error} /> : <Spinner />;

  async function testAi(over: Partial<Settings> = {}, key: string | null = apiKey) {
    if (!s) return;
    const v = { ...s, ...over };
    setAiTesting(true);
    setAiTest(null);
    try {
      const r = await api<{ models: { id: string; name: string }[] }>("/settings/ai/test", {
        json: { ai_provider: v.ai_provider, ai_base_url: v.ai_base_url, ai_model: v.ai_model, ai_api_key: key ?? "" },
      });
      setAiModels(r.models);
      setAiTest({ ok: true, text: `Connection works. ${r.models.length} model(s) available.` });
    } catch (err) {
      setAiModels([]);
      setAiTest({ ok: false, text: errorMessage(err) });
    } finally {
      setAiTesting(false);
    }
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!s) return;
    setError(null);
    try {
      const saved = await api<Settings>("/settings", {
          method: "PUT",
          json: {
            organization_name: s.organization_name,
            organization_short: s.organization_short,
            team_name: s.team_name,
            report_classification: s.report_classification,
            report_disclaimer: s.report_disclaimer,
            report_style: s.report_style,
            sla_days: s.sla_days,
            ai_style_guide: s.ai_style_guide,
            retest_proxy: s.retest_proxy,
            ai_provider: s.ai_provider,
            ai_base_url: s.ai_base_url,
            ai_model: s.ai_model,
            ...(apiKey !== null ? { ai_api_key: apiKey } : {}),
          },
        });
      setS(saved);
      setBaseline(JSON.stringify(saved));
      setApiKey(null);
      toast.success("Settings saved");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function uploadTemplate(file: File) {
    setError(null);
    const form = new FormData();
    form.append("file", file);
    try {
      const saved = await api<Settings>("/settings/report-template", { form });
      setS(saved);
      setBaseline(JSON.stringify(saved));
      toast.success("Report template uploaded");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function removeTemplate() {
    const ok = await confirm({
      title: "Remove custom template?",
      message: "Reports will use the built-in layout selected above.",
      confirmLabel: "Remove template",
      danger: true,
    });
    if (!ok) return;
    try {
      const saved = await api<Settings>("/settings/report-template", { method: "DELETE" });
      setS(saved);
      setBaseline(JSON.stringify(saved));
      toast.success("Template removed");
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <div className="max-w-4xl">
      <PageHeader title="Settings" subtitle="Organization details, remediation SLAs and report branding" />
      <div className="mb-4">
        <ErrorBox message={error} />
      </div>

      <form onSubmit={save} className="space-y-6">
        <section className="card space-y-4 p-5">
          <h2 className="font-semibold">Organization</h2>
          <div className="grid gap-4 sm:grid-cols-4">
            <Field label="Organization name">
              <input className="input" maxLength={200} value={s.organization_name} onChange={(e) => setS({ ...s, organization_name: e.target.value })} />
            </Field>
            <Field label="Short name" hint="Cover page, e.g. ACME">
              <input className="input" maxLength={20} value={s.organization_short} onChange={(e) => setS({ ...s, organization_short: e.target.value })} />
            </Field>
            <Field label="Team name">
              <input className="input" maxLength={200} value={s.team_name} onChange={(e) => setS({ ...s, team_name: e.target.value })} />
            </Field>
            <Field label="Report classification">
              <input className="input" maxLength={100} value={s.report_classification} onChange={(e) => setS({ ...s, report_classification: e.target.value })} />
            </Field>
          </div>
          <Field label="Report disclaimer" hint="Used by the generic layout and PDF export">
            <textarea className="input" rows={4} value={s.report_disclaimer} onChange={(e) => setS({ ...s, report_disclaimer: e.target.value })} />
          </Field>
          <Field label="Word report layout" hint="Applies when no custom template is uploaded" className="max-w-md">
            <select className="input" value={s.report_style} onChange={(e) => setS({ ...s, report_style: e.target.value as Settings["report_style"] })}>
              <option value="standard">Standard penetration test report</option>
              <option value="generic">Generic layout</option>
            </select>
          </Field>
        </section>

        <section className="card space-y-4 p-5">
          <div>
            <h2 className="font-semibold">Remediation SLA (days)</h2>
            <p className="text-sm text-slate-500">Used to set a finding&apos;s due date when none is given. Leave blank for no SLA.</p>
          </div>
          <div className="grid gap-4 sm:grid-cols-5">
            {SEVERITIES.map((sev) => (
              <Field key={sev} label={SEVERITY_LABEL[sev]}>
                <input
                  className="input"
                  type="number"
                  min={1}
                  max={3650}
                  value={s.sla_days[sev] ?? ""}
                  onChange={(e) => setS({ ...s, sla_days: { ...s.sla_days, [sev]: e.target.value ? Number(e.target.value) : null } })}
                />
              </Field>
            ))}
          </div>
        </section>

        <section className="card space-y-4 p-5">
          <div>
            <h2 className="font-semibold">✨ AI provider</h2>
            <p className="text-sm text-slate-500">
              Powers the finding assistant, Burp &quot;Send to PenRep&quot;, checklist runs and web retests. Use GitHub Copilot, or any
              OpenAI-compatible (<code>/chat/completions</code>) or Anthropic-compatible (<code>/v1/messages</code>) API, e.g. OpenAI, Azure/OpenRouter
              gateways, Ollama or vLLM. &quot;Server default&quot; uses <code>GITHUB_TOKEN</code> / <code>AI_MODEL</code> from the backend environment.
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Provider">
              <select
                className="input"
                value={s.ai_provider}
                onChange={(e) => {
                  setS({ ...s, ai_provider: e.target.value as Settings["ai_provider"], ai_model: "", ai_base_url: "" });
                  setAiModels([]);
                  setAiTest(null);
                  if (!e.target.value) testAi({ ai_provider: "", ai_model: "", ai_base_url: "" }, ""); // server default: fetch right away
                }}
              >
                <option value="">Server default (environment)</option>
                <option value="copilot">GitHub Copilot</option>
                <option value="openai">OpenAI-compatible API</option>
                <option value="anthropic">Anthropic-compatible API</option>
              </select>
            </Field>
            <Field
              label="Default model"
              hint={aiModels.length ? "Pick from the models the provider offers" : "Click Test connection to load the available models"}
            >
              {aiModels.length ? (
                <select className="input font-mono" value={s.ai_model} onChange={(e) => setS({ ...s, ai_model: e.target.value })}>
                  <option value="">{s.ai_provider === "copilot" || !s.ai_provider ? "Server default" : "Choose a model…"}</option>
                  {s.ai_model && !aiModels.some((m) => m.id === s.ai_model) && <option value={s.ai_model}>{s.ai_model}</option>}
                  {aiModels.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name === m.id ? m.id : `${m.name} (${m.id})`}
                    </option>
                  ))}
                </select>
              ) : (
                <input className="input font-mono" maxLength={200} value={s.ai_model} onChange={(e) => setS({ ...s, ai_model: e.target.value })} />
              )}
            </Field>
            {(s.ai_provider === "openai" || s.ai_provider === "anthropic") && (
              <Field
                label="Base URL"
                hint={s.ai_provider === "openai" ? "Default https://api.openai.com/v1" : "Default https://api.anthropic.com"}
              >
                <input
                  className="input font-mono"
                  maxLength={500}
                  placeholder="Provider default"
                  value={s.ai_base_url}
                  onChange={(e) => setS({ ...s, ai_base_url: e.target.value.trim() })}
                />
              </Field>
            )}
            {s.ai_provider !== "" && (
              <Field
                label={s.ai_provider === "copilot" ? "GitHub token" : "API key"}
                hint={s.has_ai_api_key && apiKey === null ? "A key is saved. Type to replace it." : "Stored encrypted; never shown again."}
              >
                <div className="flex gap-2">
                  <input
                    className="input font-mono"
                    type="password"
                    autoComplete="off"
                    maxLength={2000}
                    placeholder={s.has_ai_api_key && apiKey === null ? "••••••••" : ""}
                    value={apiKey ?? ""}
                    onChange={(e) => setApiKey(e.target.value)}
                  />
                  {s.has_ai_api_key && (
                    <button type="button" className="btn btn-secondary shrink-0 text-xs" onClick={() => setApiKey("")}>
                      Clear
                    </button>
                  )}
                </div>
              </Field>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" className="btn btn-secondary" disabled={aiTesting} onClick={() => testAi()}>
              {aiTesting ? "Testing…" : s.ai_provider ? "Test connection" : "Fetch models"}
            </button>
            {aiTest && <span className={`text-sm ${aiTest.ok ? "text-green-700" : "text-red-700"}`}>{aiTest.text}</span>}
            {s.ai_provider !== "" && <span className="text-xs text-slate-500">Tests the values above, saved or not. Save settings to keep them.</span>}
          </div>
        </section>

        <section className="card space-y-3 p-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="font-semibold">✨ AI writing style</h2>
              <p className="text-sm text-slate-500">
                House style that the AI follows for every rewrite and fill, so findings read consistently.
              </p>
            </div>
            <button
              type="button"
              className="btn btn-secondary shrink-0 text-xs"
              onClick={async () => {
                if (await confirm({ title: "Restore default style guide?", message: "The built-in style guide replaces the current text. Save settings to apply.", confirmLabel: "Restore" }))
                  setS({ ...s, ai_style_guide: "" });
              }}
            >
              Restore default
            </button>
          </div>
          <textarea
            className="input font-mono text-xs"
            rows={18}
            maxLength={20000}
            value={s.ai_style_guide}
            placeholder="Empty = built-in style guide"
            onChange={(e) => setS({ ...s, ai_style_guide: e.target.value })}
          />
        </section>

        <section className="card space-y-3 p-5">
          <div>
            <h2 className="font-semibold">Web retests</h2>
            <p className="text-sm text-slate-500">
              <b>Retest now</b> on a finding makes the PenRep server log in with the saved login flow and replay the saved requests itself, so the
              server must reach the targets. Leave empty to connect directly; set a proxy (e.g. an internal proxy or Burp) when it cannot.
            </p>
          </div>
          <Field label="Outbound proxy" hint="http://host:port. TLS certificates of targets are not verified." className="max-w-md">
            <input
              className="input font-mono"
              maxLength={500}
              placeholder="Direct connection"
              value={s.retest_proxy ?? ""}
              onChange={(e) => setS({ ...s, retest_proxy: e.target.value.trim() })}
            />
          </Field>
        </section>

        <div className="flex justify-end">
          <button className="btn btn-primary">Save settings</button>
        </div>
      </form>

      <section className="card mt-6 space-y-4 p-5">
        <div>
          <h2 className="font-semibold">Word report template (optional)</h2>
          <p className="text-sm text-slate-500">
            Upload a <code>.docx</code> to replace the built-in layout. Two kinds are supported:
          </p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-slate-500">
            <li>
              <b>Full template</b> (recommended) – start from the{" "}
              <a className="text-blue-700 underline" href="/api/settings/report-template/builtin">
                built-in standard template
              </a>
              , edit wording/branding in Word and upload it. Findings are repeated between{" "}
              <code className="rounded bg-slate-100 px-1">{"{{#findings}}"}</code> and{" "}
              <code className="rounded bg-slate-100 px-1">{"{{/findings}}"}</code>; table rows containing{" "}
              <code className="rounded bg-slate-100 px-1">{"{{asset.url}}"}</code>-style fields repeat per item;{" "}
              <code className="rounded bg-slate-100 px-1">{"{{rich:f.description}}"}</code>,{" "}
              <code className="rounded bg-slate-100 px-1">{"{{list:f.references}}"}</code> and{" "}
              <code className="rounded bg-slate-100 px-1">{"{{evidence:f.evidence}}"}</code> insert formatted text, lists and screenshots.
            </li>
            <li>
              <b>Branding shell</b> – cover page, headers/footers and styles only. Generated content is inserted at a paragraph containing only{" "}
              <code className="rounded bg-slate-100 px-1">{"{{content}}"}</code> (or appended at the end).
            </li>
          </ul>
          <p className="mt-1 text-sm text-slate-500">PDF exports always use the built-in generic layout.</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {s.has_report_template ? (
            <>
              <span className="text-sm">
                Current: <b>{s.report_template_name}</b>
              </span>
              <a className="btn btn-secondary" href="/api/settings/report-template">
                Download
              </a>
              <button className="btn btn-danger" onClick={removeTemplate}>
                Remove
              </button>
            </>
          ) : (
            <span className="text-sm text-slate-500">
              Using the built-in {s.report_style === "generic" ? "generic layout" : "standard template"}.
            </span>
          )}
          <button className="btn btn-primary" onClick={() => fileRef.current?.click()}>
            {s.has_report_template ? "Replace…" : "Upload template…"}
          </button>
          <input
            ref={fileRef}
            type="file"
            hidden
            accept=".docx,application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) uploadTemplate(f);
              e.target.value = "";
            }}
          />
        </div>
        <div>
          <p className="mb-1 text-xs font-semibold text-slate-600">
            Branding-shell placeholders (body, header, footer). Full templates use the keys in the built-in template, e.g.{" "}
            <code>{"{{report_title}}"}</code>, <code>{"{{date_long}}"}</code>, <code>{"{{f.title}}"}</code>:
          </p>
          <div className="flex flex-wrap gap-1">
            {PLACEHOLDERS.map((p) => (
              <code key={p} className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">
                {`{{${p}}}`}
              </code>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
