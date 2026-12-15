"use client";

import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";
import { useRouter } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { Modal } from "./ui";

// ---------------------------------------------------------------- toasts
type ToastKind = "success" | "error" | "info";
interface ToastItem {
  id: number;
  kind: ToastKind;
  message: string;
}
interface ToastApi {
  success: (message: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
}

// ---------------------------------------------------------------- confirm
export interface ConfirmOptions {
  title: string;
  message: React.ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
}
type ConfirmFn = (options: ConfirmOptions) => Promise<boolean>;

// ---------------------------------------------------------------- unsaved changes
interface UnsavedApi {
  setDirty: (key: string, dirty: boolean) => void;
  /** Runs `action` right away, or after the user agrees to discard unsaved changes. */
  guard: (action: () => void) => Promise<void>;
}

const ToastContext = createContext<ToastApi | null>(null);
const ConfirmContext = createContext<ConfirmFn | null>(null);
const UnsavedContext = createContext<UnsavedApi | null>(null);

const TOAST_STYLE: Record<ToastKind, { box: string; icon: React.ReactNode }> = {
  success: { box: "border-emerald-200 bg-white", icon: <CheckCircle2 className="h-5 w-5 text-emerald-600" aria-hidden /> },
  error: { box: "border-red-200 bg-white", icon: <XCircle className="h-5 w-5 text-red-600" aria-hidden /> },
  info: { box: "border-slate-200 bg-white", icon: <Info className="h-5 w-5 text-slate-500" aria-hidden /> },
};

const DISCARD: ConfirmOptions = {
  title: "Discard unsaved changes?",
  message: "You have changes that have not been saved. If you leave now they will be lost.",
  confirmLabel: "Discard changes",
  cancelLabel: "Keep editing",
  danger: true,
};

export function FeedbackProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const nextId = useRef(1);
  const [pending, setPending] = useState<(ConfirmOptions & { resolve: (ok: boolean) => void }) | null>(null);
  const dirty = useRef(new Set<string>());

  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const push = useCallback(
    (kind: ToastKind, message: string) => {
      const id = nextId.current++;
      setToasts((t) => [...t.slice(-3), { id, kind, message }]);
      setTimeout(() => dismiss(id), kind === "error" ? 8000 : 4000);
    },
    [dismiss],
  );
  const toast = useMemo<ToastApi>(
    () => ({ success: (m) => push("success", m), error: (m) => push("error", m), info: (m) => push("info", m) }),
    [push],
  );

  const confirm = useCallback<ConfirmFn>((options) => new Promise((resolve) => setPending({ ...options, resolve })), []);
  const close = (ok: boolean) => {
    pending?.resolve(ok);
    setPending(null);
  };

  const unsaved = useMemo<UnsavedApi>(
    () => ({
      setDirty: (key, value) => {
        if (value) dirty.current.add(key);
        else dirty.current.delete(key);
      },
      guard: async (action) => {
        if (dirty.current.size && !(await confirm(DISCARD))) return;
        dirty.current.clear();
        action();
      },
    }),
    [confirm],
  );

  useEffect(() => {
    const beforeUnload = (e: BeforeUnloadEvent) => {
      if (dirty.current.size) e.preventDefault();
    };
    // Capture phase runs before Next's <Link> handler, so every in-app link is covered.
    const onClick = (e: MouseEvent) => {
      if (!dirty.current.size || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const a = (e.target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
      if (!a || a.target === "_blank" || a.hasAttribute("download")) return;
      const url = new URL(a.href, window.location.href);
      if (url.origin !== window.location.origin || url.pathname.startsWith("/api/")) return;
      e.preventDefault();
      e.stopPropagation();
      void unsaved.guard(() => router.push(url.pathname + url.search + url.hash));
    };
    window.addEventListener("beforeunload", beforeUnload);
    document.addEventListener("click", onClick, true);
    return () => {
      window.removeEventListener("beforeunload", beforeUnload);
      document.removeEventListener("click", onClick, true);
    };
  }, [router, unsaved]);

  return (
    <ToastContext.Provider value={toast}>
      <ConfirmContext.Provider value={confirm}>
        <UnsavedContext.Provider value={unsaved}>
          {children}
          <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2" aria-live="polite">
            {toasts.map((t) => (
              <div
                key={t.id}
                role={t.kind === "error" ? "alert" : "status"}
                className={`pointer-events-auto flex items-start gap-3 rounded-lg border px-4 py-3 text-sm text-slate-800 shadow-lg ${TOAST_STYLE[t.kind].box}`}
              >
                <span className="mt-px shrink-0">{TOAST_STYLE[t.kind].icon}</span>
                <span className="flex-1 whitespace-pre-line">{t.message}</span>
                <button className="shrink-0 rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700" onClick={() => dismiss(t.id)} aria-label="Dismiss">
                  <X className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
          {pending && (
            <Modal title={pending.title} onClose={() => close(false)}>
              <div className="space-y-5">
                <div className="flex gap-3 text-sm text-slate-700">
                  {pending.danger && <AlertTriangle className="h-5 w-5 shrink-0 text-red-600" aria-hidden />}
                  <div>{pending.message}</div>
                </div>
                <div className="flex justify-end gap-2">
                  <button type="button" className="btn btn-secondary" onClick={() => close(false)}>
                    {pending.cancelLabel ?? "Cancel"}
                  </button>
                  <button type="button" className={`btn ${pending.danger ? "btn-danger" : "btn-primary"}`} onClick={() => close(true)} autoFocus>
                    {pending.confirmLabel ?? "Confirm"}
                  </button>
                </div>
              </div>
            </Modal>
          )}
        </UnsavedContext.Provider>
      </ConfirmContext.Provider>
    </ToastContext.Provider>
  );
}

function need<T>(value: T | null, name: string): T {
  if (!value) throw new Error(`${name} must be used inside <FeedbackProvider>`);
  return value;
}

export const useToast = () => need(useContext(ToastContext), "useToast");
export const useConfirm = () => need(useContext(ConfirmContext), "useConfirm");

/** Marks this component's form as dirty so navigation away asks first. Returns `guard` for programmatic navigation. */
export function useUnsavedChanges(key: string, isDirty: boolean) {
  const api = need(useContext(UnsavedContext), "useUnsavedChanges");
  useEffect(() => {
    api.setDirty(key, isDirty);
    return () => api.setDirty(key, false);
  }, [api, key, isDirty]);
  return api.guard;
}

export const useNavigationGuard = () => need(useContext(UnsavedContext), "useNavigationGuard").guard;
