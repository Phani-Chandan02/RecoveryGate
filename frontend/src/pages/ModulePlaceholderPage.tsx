interface ModulePlaceholderProps {
  title: string;
  phase: string;
  description: string;
}

export function ModulePlaceholderPage({
  title,
  phase,
  description,
}: ModulePlaceholderProps) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-xl font-semibold text-slate-900">{title}</h2>
        <span className="text-xs font-mono px-2.5 py-1 bg-amber-50 text-amber-800 border border-amber-200 rounded">
          Scheduled: {phase}
        </span>
      </div>
      <div className="bg-white border border-slate-200 rounded p-6">
        <p className="text-sm text-slate-700">{description}</p>
        <p className="text-xs text-slate-500 mt-3">
          Backend endpoints and real operational UI for this module will be
          implemented following the Recovery Proof of Concept gate.
        </p>
      </div>
    </div>
  );
}
