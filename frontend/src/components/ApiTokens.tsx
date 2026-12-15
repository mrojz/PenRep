"use client";

import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { useConfirm } from "@/components/feedback";
import { ErrorBox, Field, formatDate } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { ApiToken } from "@/lib/types";

const noopSubscribe = () => () => {};

const EXPIRY_OPTIONS = [
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "180", label: "180 days" },
  { value: "365", label: "1 year" },
  { value: "never", label: "No expiry" },
];

type Client = { id: string; label: string; file?: string; note?: string; code: (url: string, token: string) => string };

const json = (v: unknown) => JSON.stringify(v, null, 2);

const CLIENTS: Client[] = [
  {
    id: "vscode",
    label: "VS Code / GitHub Copilot",
    file: ".vscode/mcp.json (workspace) or the user-level mcp.json",
    note: "VS Code prompts for the token once and stores it securely.",
    code: (url) =>
      json({
        inputs: [{ type: "promptString", id: "penrep-token", description: "PenRep API token", password: true }],
        servers: { penrep: { type: "http", url, headers: { Authorization: "Bearer ${input:penrep-token}" } } },
      }),
  },
  {
    id: "copilot-cli",
    label: "Copilot CLI",
    file: "~/.copilot/mcp-config.json (or run /mcp add)",
    code: (url, token) =>
      json({ mcpServers: { penrep: { type: "http", url, headers: { Authorization: `Bearer ${token}` }, tools: ["*"] } } }),
  },
  {
    id: "claude-code",
    label: "Claude Code",
    note: "Run in a terminal.",
    code: (url, token) => `claude mcp add --transport http penrep ${url} --header "Authorization: Bearer ${token}"`,
  },
  {
    id: "claude-desktop",
    label: "Claude Desktop",
    file: "claude_desktop_config.json (Settings → Developer → Edit Config). Requires Node.js.",
    note: "Uses the mcp-remote bridge; the header is passed through an env variable to avoid quoting issues on Windows.",
    code: (url, token) =>
      json({
        mcpServers: {
          penrep: {
            command: "npx",
            args: ["-y", "mcp-remote", url, "--header", "Authorization:${PENREP_AUTH}"],
            env: { PENREP_AUTH: `Bearer ${token}` },
          },
        },
      }),
  },
  {
    id: "codex",
    label: "OpenAI Codex CLI",
    file: "~/.codex/config.toml — then set the PENREP_TOKEN environment variable",
    code: (url) => `[mcp_servers.penrep]\nurl = "${url}"\nbearer_token_env_var = "PENREP_TOKEN"`,
  },
  {
    id: "openai",
    label: "OpenAI API / Agents SDK",
    note: "With the Responses API, OpenAI's servers call the MCP endpoint, so it must be reachable from the internet. The Agents SDK connects from your machine.",
    code: (url, token) =>
      `# Responses API\nresponse = client.responses.create(\n    model="gpt-5",\n    tools=[{\n        "type": "mcp",\n        "server_label": "penrep",\n        "server_url": "${url}",\n        "headers": {"Authorization": "Bearer ${token}"},\n        "require_approval": "always",\n    }],\n    input="List my open critical findings",\n)\n\n# Agents SDK\nfrom agents.mcp import MCPServerStreamableHttp\npenrep = MCPServerStreamableHttp(params={"url": "${url}", "headers": {"Authorization": "Bearer ${token}"}})`,
  },
  {
    id: "cursor",
    label: "Cursor / Windsurf",
    file: "~/.cursor/mcp.json",
    code: (url, token) => json({ mcpServers: { penrep: { url, headers: { Authorization: `Bearer ${token}` } } } }),
  },
  {
    id: "gemini",
    label: "Gemini CLI",
    file: "~/.gemini/settings.json",
    code: (url, token) => json({ mcpServers: { penrep: { httpUrl: url, headers: { Authorization: `Bearer ${token}` } } } }),
  },
  {
    id: "generic",
    label: "Other clients",
    note: "Any MCP client that supports remote servers (Streamable HTTP transport) with a custom header. Stdio-only clients can use: npx -y mcp-remote <url> --header \"Authorization: Bearer <token>\"",
    code: (url, token) => `Transport: Streamable HTTP\nURL:       ${url}\nHeader:    Authorization: Bearer ${token}`,
  },
];

function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn btn-secondary px-2 py-1 text-xs"
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? "Copied ✓" : label}
    </button>
  );
}

export default function ApiTokens() {
  const confirm = useConfirm();
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [scope, setScope] = useState<"read" | "read_write">("read");
  const [expiry, setExpiry] = useState("90");
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<ApiToken | null>(null);
  const [client, setClient] = useState(CLIENTS[0].id);
  const origin = useSyncExternalStore(
    noopSubscribe,
    () => window.location.origin,
    () => "",
  );

  const load = useCallback(() => {
    api<ApiToken[]>("/auth/tokens")
      .then(setTokens)
      .catch((err) => setError(errorMessage(err)));
  }, []);
  useEffect(load, [load]);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setCreating(true);
    try {
      const token = await api<ApiToken>("/auth/tokens", {
        json: { name: name.trim(), scope, expires_in_days: expiry === "never" ? null : Number(expiry) },
      });
      setCreated(token);
      setName("");
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function revoke(t: ApiToken) {
    const ok = await confirm({
      title: "Revoke token?",
      message: `Revoke "${t.name}"? Clients using it will stop working immediately.`,
      confirmLabel: "Revoke",
      danger: true,
    });
    if (!ok) return;
    setError(null);
    try {
      await api(`/auth/tokens/${t.id}`, { method: "DELETE" });
      if (created?.id === t.id) setCreated(null);
      load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  const url = `${origin}/api/mcp`;
  const selected = CLIENTS.find((c) => c.id === client) ?? CLIENTS[0];
  const snippet = useMemo(() => selected.code(url, created?.token ?? "<YOUR_TOKEN>"), [selected, url, created]);
  const skillInstall = [
    "# PowerShell",
    ...["$HOME\\.claude\\skills\\penrep", "$HOME\\.copilot\\skills\\penrep"].map(
      (d) => `mkdir "${d}" -Force > $null; iwr ${origin}/downloads/penrep-SKILL.md -OutFile "${d}\\SKILL.md"`,
    ),
    "",
    "# macOS / Linux",
    ...["~/.claude/skills/penrep", "~/.copilot/skills/penrep"].map(
      (d) => `mkdir -p ${d} && curl -fsSL ${origin}/downloads/penrep-SKILL.md -o ${d}/SKILL.md`,
    ),
  ].join("\n");

  return (
    <div className="card space-y-5 p-5">
      <div>
        <h2 className="font-semibold">API tokens &amp; MCP</h2>
        <p className="text-sm text-slate-500">
          Connect AI assistants (Claude, ChatGPT/OpenAI, GitHub Copilot, Cursor, Gemini…) to PenRep through the Model Context Protocol. A
          token acts as you, with your project permissions. Read-only tokens cannot change anything, and nothing can be deleted through MCP.
          Tokens are private: nobody else, including admins, can see them.
        </p>
      </div>
      <ErrorBox message={error} />

      <form onSubmit={create} className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end">
        <Field label="Token name">
          <input className="input" required maxLength={100} placeholder="e.g. Claude Desktop laptop" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Access">
          <select className="input" value={scope} onChange={(e) => setScope(e.target.value as "read" | "read_write")}>
            <option value="read">Read-only</option>
            <option value="read_write">Read &amp; write</option>
          </select>
        </Field>
        <Field label="Expires">
          <select className="input" value={expiry} onChange={(e) => setExpiry(e.target.value)}>
            {EXPIRY_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </Field>
        <button className="btn btn-primary" disabled={creating || !name.trim()}>
          {creating ? "Generating…" : "Generate token"}
        </button>
      </form>

      {created?.token && (
        <div className="space-y-2 rounded-lg border border-emerald-300 bg-emerald-50 p-3">
          <p className="text-sm font-medium text-emerald-900">
            Copy your new token now — it will not be shown again.
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 break-all rounded bg-white px-2 py-1.5 font-mono text-xs" data-testid="new-token">
              {created.token}
            </code>
            <CopyButton text={created.token} />
            <button type="button" className="btn btn-secondary px-2 py-1 text-xs" onClick={() => setCreated(null)}>
              Done
            </button>
          </div>
        </div>
      )}

      {tokens === null ? null : tokens.length === 0 ? (
        <p className="text-sm text-slate-500">You have no API tokens.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Name</th>
                <th className="py-2 pr-3">Access</th>
                <th className="py-2 pr-3">Token</th>
                <th className="py-2 pr-3">Created</th>
                <th className="py-2 pr-3">Expires</th>
                <th className="py-2 pr-3">Last used</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {tokens.map((t) => (
                <tr key={t.id}>
                  <td className="py-2 pr-3 font-medium">{t.name}</td>
                  <td className="py-2 pr-3">
                    <span className={`inline-flex whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ${t.scope === "read_write" ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-700"}`}>
                      {t.scope === "read_write" ? "Read & write" : "Read-only"}
                    </span>
                  </td>
                  <td className="py-2 pr-3 font-mono text-xs text-slate-500">{t.prefix}…</td>
                  <td className="py-2 pr-3">{formatDate(t.created_at)}</td>
                  <td className={`py-2 pr-3 ${t.expired ? "font-medium text-red-600" : ""}`}>
                    {t.expires_at ? `${t.expired ? "Expired " : ""}${formatDate(t.expires_at)}` : "Never"}
                  </td>
                  <td className="py-2 pr-3">{t.last_used_at ? formatDate(t.last_used_at) : "Never"}</td>
                  <td className="py-2 text-right">
                    <button type="button" className="text-sm text-red-600 hover:underline" onClick={() => revoke(t)}>
                      Revoke
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="space-y-3 border-t border-slate-100 pt-4">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold">Connect a client</h3>
          <code className="rounded bg-slate-100 px-2 py-0.5 text-xs">{url}</code>
          <CopyButton text={url} label="Copy URL" />
        </div>
        <div className="flex flex-wrap gap-1">
          {CLIENTS.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setClient(c.id)}
              className={`rounded-full px-3 py-1 text-xs ${c.id === client ? "bg-slate-900 text-white" : "bg-slate-100 text-slate-700 hover:bg-slate-200"}`}
            >
              {c.label}
            </button>
          ))}
        </div>
        {selected.file && <p className="text-xs text-slate-500">File: {selected.file}</p>}
        <div className="relative">
          <pre className="max-h-80 overflow-auto rounded-lg bg-slate-900 p-3 text-xs text-slate-100">{snippet}</pre>
          <div className="absolute right-2 top-2">
            <CopyButton text={snippet} />
          </div>
        </div>
        {selected.note && <p className="text-xs text-slate-500">{selected.note}</p>}
        {!created?.token && <p className="text-xs text-slate-500">Replace &lt;YOUR_TOKEN&gt; with a token you generated.</p>}
      </div>

      <div className="space-y-3 border-t border-slate-100 pt-4">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold">Agent skill (Claude Code &amp; GitHub Copilot)</h3>
          <a className="btn btn-secondary px-2 py-1 text-xs" href="/downloads/penrep-SKILL.md" download="SKILL.md">
            Download SKILL.md
          </a>
        </div>
        <p className="text-sm text-slate-500">
          Teaches your assistant how to use PenRep well. It follows the house style, reuses library templates, avoids duplicate findings and
          handles retests and reports. Install it once the MCP server is connected:
        </p>
        <div className="relative">
          <pre className="overflow-auto rounded-lg bg-slate-900 p-3 text-xs text-slate-100">{skillInstall}</pre>
          <div className="absolute right-2 top-2">
            <CopyButton text={skillInstall} />
          </div>
        </div>
        <p className="text-xs text-slate-500">
          Claude Code reads <code>~/.claude/skills</code>; Copilot CLI and VS Code read <code>~/.copilot/skills</code>. For a single repository, use
          <code> .claude/skills/penrep/</code> or <code>.github/skills/penrep/</code> instead.
        </p>
      </div>

      <div className="space-y-3 border-t border-slate-100 pt-4">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold">Burp Suite extension</h3>
          <a className="btn btn-secondary px-2 py-1 text-xs" href="/downloads/penrep-burp.jar" download>
            Download penrep-burp.jar
          </a>
        </div>
        <p className="text-sm text-slate-500">
          Right-click a request or scanner issue in Burp and choose <b>Send to PenRep</b>. Pick the project and optionally describe what you
          found. The AI identifies the vulnerability, uses the matching library template (or drafts a new one for review), writes the finding
          and attaches the request and response as a screenshot. If the project already has that vulnerability, the request is
          added to the existing finding, and the request is saved with the finding for replay. For a retest, tick <b>Retest</b> next to the
          finding in the dialog (or say <code>retest WEB-003</code> in the prompt); the verdict comes from the traffic, and an expired
          session is reported instead of recorded. <b>Open in Repeater</b> reloads a finding&apos;s original request,{" "}
          <b>Replay &amp; retest</b> replays it and records the retest in one click, and <b>Retest all</b> does that for every open
          finding with a saved request. To keep sessions fresh, select a login&apos;s requests in
          Proxy history and choose <b>Save as PenRep login flow</b>; click <b>✨ Analyse with AI</b> to work out the steps, the values to carry,
          the session token and whether a person must type a code (passwords are masked first). It is stored encrypted per project and
          role (any name: Customer, Teller, Admin…), and Burp asks for a new one-time code when needed. The PenRep tab can highlight Proxy traffic to endpoints that already
          have a finding. After Send, the
          dialog stays open and shows the AI&apos;s reasoning for every decision. Choose the AI model in Burp&apos;s <b>PenRep</b> tab.
        </p>
        <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-600">
          <li>
            Burp → <i>Extensions</i> → <i>Installed</i> → <i>Add</i>, type <i>Java</i>, select the downloaded jar.
          </li>
          <li>
            Generate a <b>Read &amp; write</b> token above.
          </li>
          <li className="space-x-2">
            <span>
              Open the <i>PenRep</i> tab in Burp, enter the URL
            </span>
            <code className="rounded bg-slate-100 px-2 py-0.5 text-xs">{origin}</code>
            <CopyButton text={origin} label="Copy" />
            <span>and the token, then click <i>Save and test connection</i>.</span>
          </li>
        </ol>
      </div>
    </div>
  );
}
