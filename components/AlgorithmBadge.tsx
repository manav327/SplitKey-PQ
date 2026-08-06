type AlgorithmBadgeProps = {
  label: string;
  tone?: "kem" | "phone" | "neutral";
};

const toneClasses: Record<NonNullable<AlgorithmBadgeProps["tone"]>, string> = {
  kem: "border-[var(--accent-kem)]/40 text-[var(--accent-kem)] bg-[var(--accent-kem)]/10",
  phone: "border-[var(--accent-phone)]/40 text-[var(--accent-phone)] bg-[var(--accent-phone)]/10",
  neutral: "border-[var(--border)] text-[var(--muted)] bg-white/[0.03]",
};

export function AlgorithmBadge({ label, tone = "neutral" }: AlgorithmBadgeProps) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-1 text-[11px] font-mono-tech tracking-wide ${toneClasses[tone]}`}
    >
      {label}
    </span>
  );
}
