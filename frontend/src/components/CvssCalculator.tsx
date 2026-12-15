"use client";

import { CVSS_METRICS, DEFAULT_CVSS, buildVector, cvssScore, parseVector, severityForScore, type CvssMetrics } from "@/lib/cvss";
import type { Severity } from "@/lib/types";
import { SeverityBadge } from "./ui";

/** Optional CVSS v3.1 calculator. `vector` null means CVSS is not used for this finding. */
export function CvssCalculator({
  vector,
  onChange,
  disabled,
}: {
  vector: string | null;
  onChange: (vector: string | null, suggested: Severity | null) => void;
  disabled?: boolean;
}) {
  const metrics = parseVector(vector);
  const enabled = vector !== null;

  function update(next: CvssMetrics) {
    onChange(buildVector(next), severityForScore(cvssScore(next)));
  }

  return (
    <div className="rounded-md border border-slate-200 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <label className="flex items-center gap-2 text-sm font-medium">
          <input
            type="checkbox"
            checked={enabled}
            disabled={disabled}
            onChange={(e) => (e.target.checked ? update(DEFAULT_CVSS) : onChange(null, null))}
          />
          Score with CVSS v3.1 (optional)
        </label>
        {metrics && (
          <div className="flex items-center gap-2">
            <SeverityBadge severity={severityForScore(cvssScore(metrics))} score={cvssScore(metrics)} />
          </div>
        )}
      </div>
      {enabled && (
        <>
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {CVSS_METRICS.map((m) => (
              <div key={m.key}>
                <div className="mb-1 text-xs font-semibold text-slate-600">
                  {m.name} ({m.key})
                </div>
                <div className="flex flex-wrap gap-1">
                  {m.options.map(([value, label]) => {
                    const active = metrics?.[m.key] === value;
                    return (
                      <button
                        type="button"
                        key={value}
                        disabled={disabled}
                        onClick={() => update({ ...(metrics ?? DEFAULT_CVSS), [m.key]: value })}
                        className={`rounded border px-2 py-1 text-xs ${
                          active ? "border-slate-900 bg-slate-900 text-white" : "border-slate-300 bg-white hover:bg-slate-50"
                        }`}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
          <input
            className="input mt-3 font-mono text-xs"
            value={vector ?? ""}
            disabled={disabled}
            onChange={(e) => {
              const parsed = parseVector(e.target.value);
              onChange(e.target.value, parsed ? severityForScore(cvssScore(parsed)) : null);
            }}
            placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
          />
          {!metrics && <p className="mt-1 text-xs text-red-600">Invalid vector string</p>}
        </>
      )}
    </div>
  );
}
