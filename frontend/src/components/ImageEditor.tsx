"use client";

import { useCallback, useEffect, useRef, useState } from "react";

type Tool = "rect" | "blur" | "crop";
type Rect = { x: number; y: number; w: number; h: number };
type Point = { x: number; y: number };

const MAX_HISTORY = 25;

function cloneCanvas(src: HTMLCanvasElement): HTMLCanvasElement {
  const c = document.createElement("canvas");
  c.width = src.width;
  c.height = src.height;
  c.getContext("2d")!.drawImage(src, 0, 0);
  return c;
}

function normalize(a: Point, b: Point): Rect {
  return { x: Math.min(a.x, b.x), y: Math.min(a.y, b.y), w: Math.abs(a.x - b.x), h: Math.abs(a.y - b.y) };
}

function blurPass(src: Uint8ClampedArray, dst: Uint8ClampedArray, w: number, h: number, r: number, horizontal: boolean) {
  const div = 2 * r + 1;
  const outer = horizontal ? h : w;
  const inner = horizontal ? w : h;
  for (let o = 0; o < outer; o++) {
    const idx = (i: number) => (horizontal ? (o * w + i) * 4 : (i * w + o) * 4);
    for (let c = 0; c < 4; c++) {
      let sum = 0;
      for (let i = -r; i <= r; i++) sum += src[idx(Math.min(inner - 1, Math.max(0, i))) + c];
      for (let i = 0; i < inner; i++) {
        dst[idx(i) + c] = sum / div;
        sum += src[idx(Math.min(inner - 1, i + r + 1)) + c] - src[idx(Math.max(0, i - r)) + c];
      }
    }
  }
}

/** Separable box blur, 3 passes ≈ gaussian. */
function boxBlur(img: ImageData, radius: number) {
  const tmp = new Uint8ClampedArray(img.data.length);
  for (let p = 0; p < 3; p++) {
    blurPass(img.data, tmp, img.width, img.height, radius, true);
    blurPass(tmp, img.data, img.width, img.height, radius, false);
  }
}

export function ImageEditor({
  src,
  onSave,
  onClose,
}: {
  src: string;
  onSave: (blob: Blob) => Promise<void>;
  onClose: () => void;
}) {
  const viewRef = useRef<HTMLCanvasElement>(null);
  const imageRef = useRef<HTMLCanvasElement | null>(null);
  const historyRef = useRef<HTMLCanvasElement[]>([]);
  const dragRef = useRef<Point | null>(null);

  const [tool, setTool] = useState<Tool>("rect");
  const [color, setColor] = useState("#ff0000");
  const [lineWidth, setLineWidth] = useState(4);
  const [filled, setFilled] = useState(false);
  const [blurRadius, setBlurRadius] = useState(12);
  const [historySize, setHistorySize] = useState(0);
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const render = useCallback(
    (preview?: Rect) => {
      const view = viewRef.current;
      const image = imageRef.current;
      if (!view || !image) return;
      if (view.width !== image.width || view.height !== image.height) {
        view.width = image.width;
        view.height = image.height;
      }
      const ctx = view.getContext("2d")!;
      ctx.clearRect(0, 0, view.width, view.height);
      ctx.drawImage(image, 0, 0);
      if (!preview) return;
      const { x, y, w, h } = preview;
      const scale = Math.max(1, image.width / (view.getBoundingClientRect().width || image.width));
      if (tool === "crop") {
        ctx.fillStyle = "rgba(0,0,0,0.55)";
        ctx.fillRect(0, 0, view.width, y);
        ctx.fillRect(0, y + h, view.width, view.height - y - h);
        ctx.fillRect(0, y, x, h);
        ctx.fillRect(x + w, y, view.width - x - w, h);
      }
      if (tool === "rect") {
        drawRect(ctx, preview);
      } else {
        ctx.save();
        ctx.setLineDash([6 * scale, 4 * scale]);
        ctx.lineWidth = 1.5 * scale;
        ctx.strokeStyle = "#ffffff";
        ctx.strokeRect(x, y, w, h);
        ctx.strokeStyle = "#000000";
        ctx.lineDashOffset = 5 * scale;
        ctx.strokeRect(x, y, w, h);
        if (tool === "blur") {
          ctx.fillStyle = "rgba(59,130,246,0.15)";
          ctx.fillRect(x, y, w, h);
        }
        ctx.restore();
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [tool, color, lineWidth, filled],
  );

  function drawRect(ctx: CanvasRenderingContext2D, r: Rect) {
    ctx.save();
    if (filled) {
      ctx.fillStyle = color;
      ctx.fillRect(r.x, r.y, r.w, r.h);
    } else {
      ctx.strokeStyle = color;
      ctx.lineWidth = lineWidth;
      ctx.strokeRect(r.x + lineWidth / 2, r.y + lineWidth / 2, Math.max(0, r.w - lineWidth), Math.max(0, r.h - lineWidth));
    }
    ctx.restore();
  }

  useEffect(() => {
    const img = new Image();
    img.onload = () => {
      const c = document.createElement("canvas");
      c.width = img.naturalWidth;
      c.height = img.naturalHeight;
      c.getContext("2d")!.drawImage(img, 0, 0);
      imageRef.current = c;
      setSize({ w: c.width, h: c.height });
    };
    img.onerror = () => setError("Could not load image");
    img.src = src;
  }, [src]);

  useEffect(() => {
    render();
  }, [size, render]);

  function toImage(e: React.PointerEvent<HTMLCanvasElement>): Point {
    const view = viewRef.current!;
    const r = view.getBoundingClientRect();
    return {
      x: Math.round(Math.min(view.width, Math.max(0, ((e.clientX - r.left) * view.width) / r.width))),
      y: Math.round(Math.min(view.height, Math.max(0, ((e.clientY - r.top) * view.height) / r.height))),
    };
  }

  function pushHistory() {
    historyRef.current.push(cloneCanvas(imageRef.current!));
    if (historyRef.current.length > MAX_HISTORY) historyRef.current.shift();
    setHistorySize(historyRef.current.length);
  }

  function apply(rect: Rect) {
    const image = imageRef.current!;
    pushHistory();
    if (tool === "crop") {
      const c = document.createElement("canvas");
      c.width = rect.w;
      c.height = rect.h;
      c.getContext("2d")!.drawImage(image, rect.x, rect.y, rect.w, rect.h, 0, 0, rect.w, rect.h);
      imageRef.current = c;
      setSize({ w: c.width, h: c.height });
    } else if (tool === "blur") {
      const ctx = image.getContext("2d")!;
      const data = ctx.getImageData(rect.x, rect.y, rect.w, rect.h);
      boxBlur(data, blurRadius);
      ctx.putImageData(data, rect.x, rect.y);
    } else {
      drawRect(image.getContext("2d")!, rect);
    }
    render();
  }

  const undo = useCallback(() => {
    const prev = historyRef.current.pop();
    if (!prev) return;
    imageRef.current = prev;
    setHistorySize(historyRef.current.length);
    setSize({ w: prev.width, h: prev.height });
    render();
  }, [render]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") {
        e.preventDefault();
        undo();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [undo]);

  async function save() {
    const image = imageRef.current;
    if (!image) return;
    setSaving(true);
    setError(null);
    try {
      const blob = await new Promise<Blob>((resolve, reject) =>
        image.toBlob((b) => (b ? resolve(b) : reject(new Error("Could not encode image"))), "image/png"),
      );
      await onSave(blob);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setSaving(false);
    }
  }

  const toolButton = (t: Tool, label: string) => (
    <button
      type="button"
      onClick={() => setTool(t)}
      className={`btn ${tool === t ? "bg-blue-600 text-white ring-2 ring-blue-300" : "btn-secondary"}`}
      aria-pressed={tool === t}
    >
      {label}
    </button>
  );

  return (
    <div className="fixed inset-0 z-[60] flex flex-col bg-slate-950/95">
      <div className="flex flex-wrap items-center gap-3 border-b border-slate-800 bg-slate-900 px-4 py-3 text-sm text-slate-200">
        <span className="mr-2 font-semibold text-white">Edit evidence</span>
        {toolButton("rect", "▭ Rectangle")}
        {toolButton("blur", "◌ Blur")}
        {toolButton("crop", "⛶ Crop")}

        {tool === "rect" && (
          <div className="flex items-center gap-3">
            <label className="flex items-center gap-1">
              Color
              <input type="color" value={color} onChange={(e) => setColor(e.target.value)} className="h-8 w-10 cursor-pointer rounded border-0 bg-transparent" />
            </label>
            {["#ff0000", "#ffcc00", "#00c853", "#2962ff", "#000000"].map((c) => (
              <button
                key={c}
                type="button"
                title={c}
                onClick={() => setColor(c)}
                className={`h-6 w-6 rounded-full border-2 ${color === c ? "border-white" : "border-slate-600"}`}
                style={{ backgroundColor: c }}
              />
            ))}
            <label className="flex items-center gap-1">
              Width
              <input type="range" min={1} max={20} value={lineWidth} onChange={(e) => setLineWidth(+e.target.value)} disabled={filled} />
            </label>
            <label className="flex items-center gap-1">
              <input type="checkbox" checked={filled} onChange={(e) => setFilled(e.target.checked)} />
              Filled (redact)
            </label>
          </div>
        )}
        {tool === "blur" && (
          <label className="flex items-center gap-2">
            Strength
            <input type="range" min={3} max={40} value={blurRadius} onChange={(e) => setBlurRadius(+e.target.value)} />
            <span className="text-xs text-slate-400">For sensitive data prefer a filled rectangle.</span>
          </label>
        )}
        {tool === "crop" && <span className="text-xs text-slate-400">Drag to select the area to keep.</span>}

        <div className="ml-auto flex items-center gap-2">
          {size && (
            <span className="text-xs text-slate-400">
              {size.w}×{size.h}px
            </span>
          )}
          <button type="button" className="btn btn-secondary" onClick={undo} disabled={historySize === 0}>
            ↶ Undo
          </button>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>
            Cancel
          </button>
          <button type="button" className="btn bg-green-600 text-white hover:bg-green-500" onClick={save} disabled={saving || historySize === 0}>
            {saving ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
      {error && <div className="bg-red-600 px-4 py-2 text-sm text-white">{error}</div>}
      <div className="flex flex-1 items-center justify-center overflow-auto p-6">
        {!size && !error && <span className="text-slate-400">Loading image…</span>}
        <canvas
          ref={viewRef}
          className="max-h-full max-w-full cursor-crosshair touch-none bg-white shadow-2xl"
          style={{ display: size ? "block" : "none", maxHeight: "calc(100vh - 140px)" }}
          onPointerDown={(e) => {
            e.currentTarget.setPointerCapture(e.pointerId);
            dragRef.current = toImage(e);
          }}
          onPointerMove={(e) => {
            if (dragRef.current) render(normalize(dragRef.current, toImage(e)));
          }}
          onPointerUp={(e) => {
            const start = dragRef.current;
            dragRef.current = null;
            if (!start) return;
            const rect = normalize(start, toImage(e));
            if (rect.w < 3 || rect.h < 3) return render();
            apply(rect);
          }}
        />
      </div>
      <div className="border-t border-slate-800 bg-slate-900 px-4 py-2 text-xs text-slate-400">
        Saving replaces the stored image — the original is not kept, so blurred/redacted data cannot be recovered from PenRep. Ctrl+Z to undo.
      </div>
    </div>
  );
}
