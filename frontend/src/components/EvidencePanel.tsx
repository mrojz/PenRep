"use client";

import { Pencil } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorMessage } from "@/lib/api";
import type { Evidence } from "@/lib/types";
import { useConfirm } from "./feedback";
import { ImageEditor } from "./ImageEditor";
import { EmptyState, ErrorBox } from "./ui";

const ACCEPT = "image/png,image/jpeg,image/gif,image/webp,image/bmp";

function EvidenceItem({
  ev,
  index,
  count,
  canEdit,
  onChanged,
  onMove,
  onDelete,
  onEditImage,
}: {
  ev: Evidence;
  index: number;
  count: number;
  canEdit: boolean;
  onChanged: (ev: Evidence) => void;
  onMove: (dir: -1 | 1) => void;
  onDelete: () => void;
  onEditImage: () => void;
}) {
  const [caption, setCaption] = useState(ev.caption);
  const [content, setContent] = useState(ev.content ?? "");
  const [editingText, setEditingText] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const dirty = caption !== ev.caption || (ev.kind === "text" && content !== (ev.content ?? ""));

  async function save() {
    setError(null);
    try {
      const json: Record<string, string> = { caption };
      if (ev.kind === "text") json.content = content;
      onChanged(await api<Evidence>(`/evidence/${ev.id}`, { method: "PATCH", json }));
      setEditingText(false);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <div className="card overflow-hidden">
      <div className="flex items-center justify-between border-b border-slate-100 bg-slate-50 px-3 py-2 text-xs text-slate-500">
        <span>
          #{index + 1} · {ev.kind === "image" ? `Image ${ev.width ?? "?"}×${ev.height ?? "?"}` : "Text / HTTP"}
        </span>
        {canEdit && (
          <div className="flex gap-1">
            <button className="btn btn-ghost px-2 py-1" disabled={index === 0} onClick={() => onMove(-1)} title="Move up">
              ↑
            </button>
            <button className="btn btn-ghost px-2 py-1" disabled={index === count - 1} onClick={() => onMove(1)} title="Move down">
              ↓
            </button>
            {ev.kind === "image" && (
              <button className="btn btn-ghost px-2 py-1" onClick={onEditImage}>
                <Pencil className="h-3.5 w-3.5" aria-hidden /> Edit image
              </button>
            )}
            {ev.kind === "text" && !editingText && (
              <button className="btn btn-ghost px-2 py-1" onClick={() => setEditingText(true)}>
                <Pencil className="h-3.5 w-3.5" aria-hidden /> Edit
              </button>
            )}
            <button className="btn btn-ghost px-2 py-1 text-red-600" onClick={onDelete}>
              Delete
            </button>
          </div>
        )}
      </div>
      <div className="p-3">
        {ev.kind === "image" && ev.url && (
          <a href={ev.url} target="_blank" rel="noreferrer">
            <img src={ev.url} alt={ev.caption || "Evidence"} className="mx-auto max-h-[480px] rounded border border-slate-200" />
          </a>
        )}
        {ev.kind === "text" &&
          (editingText ? (
            <textarea className="input font-mono text-xs" rows={12} value={content} onChange={(e) => setContent(e.target.value)} />
          ) : (
            <pre className="max-h-[400px] overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-3 font-mono text-xs text-slate-100">{ev.content}</pre>
          ))}
        <div className="mt-3 flex gap-2">
          <input
            className="input text-sm"
            placeholder="Caption (shown under the figure in the report)"
            value={caption}
            maxLength={500}
            disabled={!canEdit}
            onChange={(e) => setCaption(e.target.value)}
          />
          {canEdit && (dirty || editingText) && (
            <>
              <button className="btn btn-primary" onClick={save}>
                Save
              </button>
              <button
                className="btn btn-secondary"
                onClick={() => {
                  setCaption(ev.caption);
                  setContent(ev.content ?? "");
                  setEditingText(false);
                }}
              >
                Cancel
              </button>
            </>
          )}
        </div>
        <ErrorBox message={error} />
      </div>
    </div>
  );
}

export function EvidencePanel({
  findingId,
  retestId,
  canEdit,
  onCountChange,
}: {
  findingId: string;
  /** Scope the panel to a retest's proof of concept instead of the finding's own evidence. */
  retestId?: string;
  canEdit: boolean;
  onCountChange?: (n: number) => void;
}) {
  const confirm = useConfirm();
  const [items, setItems] = useState<Evidence[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(0);
  const [dragOver, setDragOver] = useState(false);
  const [editing, setEditing] = useState<Evidence | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const update = useCallback(
    (next: Evidence[]) => {
      setItems(next);
      onCountChange?.(next.length);
    },
    [onCountChange],
  );

  useEffect(() => {
    const query = retestId ? `?retest_id=${encodeURIComponent(retestId)}` : "";
    api<Evidence[]>(`/findings/${findingId}/evidence${query}`).then(update).catch((e) => setError(errorMessage(e)));
  }, [findingId, retestId, update]);

  const upload = useCallback(
    async (files: File[]) => {
      const images = files.filter((f) => f.type.startsWith("image/"));
      if (images.length === 0) {
        setError("Only image files can be uploaded as evidence.");
        return;
      }
      setError(null);
      setUploading((n) => n + images.length);
      const added: Evidence[] = [];
      for (const file of images) {
        try {
          const form = new FormData();
          form.append("file", file, file.name || "pasted.png");
          form.append("caption", "");
          if (retestId) form.append("retest_id", retestId);
          added.push(await api<Evidence>(`/findings/${findingId}/evidence/image`, { form }));
        } catch (e) {
          setError(`${file.name || "image"}: ${errorMessage(e)}`);
        } finally {
          setUploading((n) => n - 1);
        }
      }
      setItems((prev) => {
        const next = [...(prev ?? []), ...added];
        onCountChange?.(next.length);
        return next;
      });
    },
    [findingId, retestId, onCountChange],
  );

  // The finding's own panel accepts screenshots pasted anywhere on the page (unless typing in a field or
  // a more specific drop zone, e.g. a retest's, already handled the paste). Retest panels only take
  // pastes on their own drop zone.
  useEffect(() => {
    if (!canEdit || retestId) return;
    const onPaste = (e: ClipboardEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA")) return;
      const files = Array.from(e.clipboardData?.files ?? []).filter((f) => f.type.startsWith("image/"));
      if (files.length) {
        e.preventDefault();
        upload(files);
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [canEdit, retestId, upload]);

  async function move(index: number, dir: -1 | 1) {
    if (!items) return;
    const next = [...items];
    [next[index], next[index + dir]] = [next[index + dir], next[index]];
    setItems(next);
    try {
      await api(`/findings/${findingId}/evidence/reorder`, { method: "POST", json: { ids: next.map((e) => e.id) } });
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function remove(ev: Evidence) {
    if (!(await confirm({ title: "Delete evidence?", message: "This evidence item will be permanently deleted.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api(`/evidence/${ev.id}`, { method: "DELETE" });
      update((items ?? []).filter((x) => x.id !== ev.id));
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  const replace = (ev: Evidence) => update((items ?? []).map((x) => (x.id === ev.id ? ev : x)));

  return (
    <div className="space-y-4">
      {canEdit && (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            upload(Array.from(e.dataTransfer.files));
          }}
          onPaste={(e) => {
            const target = e.target as HTMLElement;
            if (target.tagName === "INPUT" || target.tagName === "TEXTAREA") return;
            const files = Array.from(e.clipboardData.files).filter((f) => f.type.startsWith("image/"));
            if (files.length) {
              e.preventDefault();
              upload(files);
            }
          }}
          tabIndex={0}
          className={`rounded-lg border-2 border-dashed text-center text-sm outline-none transition focus:border-blue-500 focus:bg-blue-50/50 ${
            retestId ? "p-3" : "p-5"
          } ${dragOver ? "border-blue-500 bg-blue-50" : "border-slate-300 text-slate-500"}`}
        >
          <p className={retestId ? "mb-2 text-xs" : "mb-3"}>
            {retestId ? (
              <>
                Drop screenshots here, or click this box and <b>paste (Ctrl+V)</b>.
              </>
            ) : (
              <>
                Drag &amp; drop screenshots here, or <b>paste (Ctrl+V)</b> from the clipboard.
              </>
            )}
          </p>
          <div className="flex justify-center gap-2">
            <button type="button" className="btn btn-secondary" onClick={() => fileRef.current?.click()}>
              Choose images…
            </button>
          </div>
          <input
            ref={fileRef}
            type="file"
            accept={ACCEPT}
            multiple
            hidden
            onChange={(e) => {
              upload(Array.from(e.target.files ?? []));
              e.target.value = "";
            }}
          />
          {uploading > 0 && <p className="mt-2 text-blue-600">Uploading {uploading}…</p>}
        </div>
      )}
      <ErrorBox message={error} />
      {items === null && !error && <p className="text-sm text-slate-500">Loading evidence…</p>}
      {items?.length === 0 && (retestId ? <p className="text-xs text-slate-500">No PoC screenshots yet.</p> : !canEdit && <EmptyState>No evidence yet.</EmptyState>)}
      {items?.map((ev, i) => (
        <EvidenceItem
          key={`${ev.id}-${ev.url ?? ""}`}
          ev={ev}
          index={i}
          count={items.length}
          canEdit={canEdit}
          onChanged={replace}
          onMove={(dir) => move(i, dir)}
          onDelete={() => remove(ev)}
          onEditImage={() => setEditing(ev)}
        />
      ))}



      {editing?.url && (
        <ImageEditor
          src={editing.url}
          onClose={() => setEditing(null)}
          onSave={async (blob) => {
            const form = new FormData();
            form.append("file", blob, "edited.png");
            replace(await api<Evidence>(`/evidence/${editing.id}/file`, { method: "PUT", form }));
            setEditing(null);
          }}
        />
      )}
    </div>
  );
}
