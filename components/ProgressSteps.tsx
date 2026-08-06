export type ProgressStep = {
  key: string;
  label: string;
};

export function ProgressSteps({
  steps,
  currentIndex,
  errored = false,
}: {
  steps: ProgressStep[];
  currentIndex: number;
  errored?: boolean;
}) {
  return (
    <ol className="flex flex-col gap-1">
      {steps.map((step, i) => {
        const done = i < currentIndex || (i === currentIndex && errored === false && currentIndex === steps.length - 1);
        const isCurrent = i === currentIndex;
        const isError = isCurrent && errored;
        return (
          <li key={step.key} className="flex items-center gap-3 py-1">
            <span
              className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[10px] font-mono-tech ${
                isError
                  ? "border-[var(--accent-danger)] text-[var(--accent-danger)]"
                  : done
                  ? "border-[var(--accent-phone)] bg-[var(--accent-phone)]/15 text-[var(--accent-phone)]"
                  : isCurrent
                  ? "border-[var(--accent-kem)] text-[var(--accent-kem)] animate-pulse"
                  : "border-[var(--border)] text-[var(--muted)]"
              }`}
            >
              {isError ? "!" : done ? "✓" : i + 1}
            </span>
            <span
              className={`text-sm ${
                isError
                  ? "text-[var(--accent-danger)]"
                  : isCurrent || done
                  ? "text-[var(--foreground)]"
                  : "text-[var(--muted)]"
              }`}
            >
              {step.label}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
