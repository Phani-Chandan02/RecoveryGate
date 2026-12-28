import { useEffect, useRef, useState } from "react";
import { AlertTriangle, X } from "lucide-react";
import { GlassButton } from "./GlassButton";

interface ConfirmActionDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  requireHold?: boolean;
  isBusy?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export function ConfirmActionDialog({
  open,
  title,
  description,
  confirmLabel,
  requireHold = false,
  isBusy = false,
  onConfirm,
  onCancel,
}: ConfirmActionDialogProps) {
  const [holdProgress, setHoldProgress] = useState(0);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    if (!open) {
      setHoldProgress(0);
      if (timerRef.current) window.clearInterval(timerRef.current);
    }
  }, [open]);

  if (!open) return null;

  const startHold = () => {
    if (!requireHold || isBusy) return;
    if (timerRef.current) window.clearInterval(timerRef.current);
    const start = Date.now();
    const duration = 900;
    timerRef.current = window.setInterval(() => {
      const pct = Math.min(100, ((Date.now() - start) / duration) * 100);
      setHoldProgress(pct);
      if (pct >= 100) {
        if (timerRef.current) window.clearInterval(timerRef.current);
        void onConfirm();
      }
    }, 30);
  };

  const stopHold = () => {
    if (timerRef.current) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    setHoldProgress(0);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/75 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <div className="rg-glass-elevated w-full max-w-md rounded-2xl p-6">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5 text-rose-200">
            <AlertTriangle className="h-5 w-5 shrink-0" aria-hidden="true" />
            <h3 id="confirm-dialog-title" className="text-base font-semibold">
              {title}
            </h3>
          </div>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="rg-focus-ring rounded-lg p-1 text-slate-400 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-3 text-sm text-slate-300 leading-relaxed">{description}</p>

        <div className="mt-6 flex flex-wrap items-center justify-end gap-2.5">
          <GlassButton variant="ghost" onClick={onCancel} disabled={isBusy}>
            Cancel
          </GlassButton>

          {requireHold ? (
            <div className="flex flex-col items-end gap-2">
              <button
                type="button"
                disabled={isBusy}
                onMouseDown={startHold}
                onMouseUp={stopHold}
                onMouseLeave={stopHold}
                onTouchStart={startHold}
                onTouchEnd={stopHold}
                className="rg-focus-ring relative overflow-hidden h-10 px-4 rounded-xl bg-rose-500/20 text-rose-100 border border-rose-400/45 text-sm font-medium whitespace-nowrap"
              >
                <span
                  className="absolute inset-y-0 left-0 bg-rose-500/45 transition-none"
                  style={{ width: `${holdProgress}%` }}
                />
                <span className="relative z-10">Hold to {confirmLabel}</span>
              </button>
              <button
                type="button"
                disabled={isBusy}
                onClick={() => void onConfirm()}
                className="rg-focus-ring text-xs text-slate-400 hover:text-rose-200 underline underline-offset-2"
              >
                Accessible fallback: click once to {confirmLabel.toLowerCase()}
              </button>
            </div>
          ) : (
            <GlassButton variant="danger" isLoading={isBusy} onClick={() => void onConfirm()}>
              {confirmLabel}
            </GlassButton>
          )}
        </div>
      </div>
    </div>
  );
}
