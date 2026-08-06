import type { ReactNode } from "react";

type CryptoCardProps = {
  icon: ReactNode;
  title: string;
  subtitle: string;
  tone: "kem" | "phone";
  active: boolean;
  statusLine: string;
};

const toneVars: Record<"kem" | "phone", { glow: string; ring: string; text: string }> = {
  kem: {
    glow: "var(--accent-kem-glow)",
    ring: "border-[var(--accent-kem)]/40",
    text: "text-[var(--accent-kem)]",
  },
  phone: {
    glow: "var(--accent-phone-glow)",
    ring: "border-[var(--accent-phone)]/40",
    text: "text-[var(--accent-phone)]",
  },
};

export function CryptoCard({ icon, title, subtitle, tone, active, statusLine }: CryptoCardProps) {
  const v = toneVars[tone];
  return (
    <div
      style={active ? ({ "--glow-color": v.glow } as React.CSSProperties) : undefined}
      className={`flex-1 rounded-2xl border ${
        active ? v.ring : "border-[var(--border)]"
      } bg-[var(--background-elevated)]/80 p-5 transition-all duration-500 ${
        active ? "animate-pulse-glow" : ""
      }`}
    >
      <div className="flex items-start gap-3">
        <div
          className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border ${
            active ? v.ring : "border-[var(--border)]"
          } ${active ? v.text : "text-[var(--muted)]"}`}
        >
          {icon}
        </div>
        <div className="min-w-0">
          <h3 className={`font-semibold ${active ? v.text : "text-[var(--foreground)]"}`}>
            {title}
          </h3>
          <p className="text-sm text-[var(--muted)]">{subtitle}</p>
        </div>
      </div>
      <p className="mt-4 font-mono-tech text-xs text-[var(--muted)]">{statusLine}</p>
    </div>
  );
}
