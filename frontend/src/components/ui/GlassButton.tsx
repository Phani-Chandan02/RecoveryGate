import type { ButtonHTMLAttributes, ReactNode } from "react";
import { Loader2 } from "lucide-react";

type Variant = "primary" | "secondary" | "danger" | "ghost";
type Size = "sm" | "md";

interface GlassButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  icon?: ReactNode;
  isLoading?: boolean;
  loadingText?: string;
}

const VARIANT_CLASSES: Record<Variant, string> = {
  primary:
    "bg-teal-400/20 text-teal-100 border border-teal-300/40 hover:bg-teal-400/30 hover:border-teal-300/60 shadow-[inset_0_1px_0_rgba(255,255,255,0.18),0_10px_24px_-12px_rgba(45,212,191,0.45)]",
  secondary:
    "bg-slate-800/70 text-slate-100 border border-slate-400/25 hover:bg-slate-700/80 hover:border-slate-300/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.10)]",
  danger:
    "bg-rose-500/20 text-rose-100 border border-rose-400/40 hover:bg-rose-500/30 hover:border-rose-300/60 shadow-[inset_0_1px_0_rgba(255,255,255,0.14),0_10px_24px_-12px_rgba(244,63,94,0.4)]",
  ghost:
    "bg-transparent text-slate-300 border border-transparent hover:bg-slate-800/60 hover:text-white",
};

const SIZE_CLASSES: Record<Size, string> = {
  sm: "h-9 px-3.5 text-xs gap-1.5 rounded-xl",
  md: "h-10 px-4 text-sm gap-2 rounded-xl",
};

export function GlassButton({
  variant = "secondary",
  size = "md",
  icon,
  isLoading = false,
  loadingText,
  disabled,
  className = "",
  children,
  ...rest
}: GlassButtonProps) {
  return (
    <button
      disabled={disabled || isLoading}
      className={`rg-focus-ring inline-flex items-center justify-center font-medium whitespace-nowrap transition-all duration-200 ease-spring active:scale-[0.98] disabled:opacity-50 disabled:cursor-not-allowed ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`}
      {...rest}
    >
      {isLoading ? (
        <Loader2 className="h-4 w-4 animate-spin shrink-0" aria-hidden="true" />
      ) : (
        icon && <span className="shrink-0">{icon}</span>
      )}
      <span>{isLoading && loadingText ? loadingText : children}</span>
    </button>
  );
}
