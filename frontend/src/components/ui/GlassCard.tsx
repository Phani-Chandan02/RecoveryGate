import type { ReactNode } from "react";

interface GlassCardProps {
  children: ReactNode;
  variant?: "surface" | "elevated";
  className?: string;
  title?: string;
  subtitle?: string;
  action?: ReactNode;
}

export function GlassCard({
  children,
  variant = "surface",
  className = "",
  title,
  subtitle,
  action,
}: GlassCardProps) {
  const base = variant === "elevated" ? "rg-glass-elevated" : "rg-glass-surface";
  return (
    <section
      className={`${base} rounded-2xl p-5 transition-[transform,box-shadow] duration-300 ease-spring ${className}`}
    >
      {(title || action) && (
        <header className="flex flex-wrap items-start justify-between gap-3 mb-4">
          <div className="min-w-0">
            {title && (
              <h2 className="text-base font-semibold tracking-tight text-slate-100">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">{subtitle}</p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </header>
      )}
      {children}
    </section>
  );
}
