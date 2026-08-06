export type StateTone = "idle" | "progress" | "success" | "warning" | "danger";

const toneStyles: Record<StateTone, string> = {
  idle: "bg-white/[0.04] text-[var(--muted)] border-[var(--border)]",
  progress: "bg-[var(--accent-kem)]/10 text-[var(--accent-kem)] border-[var(--accent-kem)]/30",
  success: "bg-[var(--accent-phone)]/10 text-[var(--accent-phone)] border-[var(--accent-phone)]/30",
  warning: "bg-[var(--accent-warn)]/10 text-[var(--accent-warn)] border-[var(--accent-warn)]/30",
  danger: "bg-[var(--accent-danger)]/10 text-[var(--accent-danger)] border-[var(--accent-danger)]/30",
};

const dotStyles: Record<StateTone, string> = {
  idle: "bg-[var(--muted)]",
  progress: "bg-[var(--accent-kem)] animate-pulse",
  success: "bg-[var(--accent-phone)]",
  warning: "bg-[var(--accent-warn)] animate-pulse",
  danger: "bg-[var(--accent-danger)]",
};

export function StatePill({ label, tone }: { label: string; tone: StateTone }) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm font-medium ${toneStyles[tone]}`}
    >
      <span className={`h-2 w-2 rounded-full ${dotStyles[tone]}`} />
      {label}
    </span>
  );
}
