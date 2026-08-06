type KeyConvergenceProps = {
  active: boolean;
  label: string;
};

/** Visualizes Mac share A and phone share B combining into the reconstructed AES-256 key. */
export function KeyConvergence({ active, label }: KeyConvergenceProps) {
  return (
    <div className="flex items-center justify-center gap-3 py-2">
      <div
        className={`h-2 w-2 rounded-full ${
          active ? "bg-[var(--accent-kem)] animate-converge" : "bg-[var(--border)]"
        }`}
        style={active ? ({ "--from-x": "-24px" } as React.CSSProperties) : undefined}
      />
      <span className="font-mono-tech text-xs text-[var(--muted)]">Vault share</span>
      <span className="text-[var(--muted)]">XOR</span>
      <span className="font-mono-tech text-xs text-[var(--muted)]">Signer share</span>
      <span className="text-[var(--muted)]">=</span>
      <span
        className={`rounded-full border px-3 py-1 text-xs font-mono-tech transition-colors duration-500 ${
          active
            ? "border-[var(--accent-key)]/50 text-[var(--accent-key)] bg-[var(--accent-key)]/10"
            : "border-[var(--border)] text-[var(--muted)]"
        }`}
      >
        {label}
      </span>
      <div
        className={`h-2 w-2 rounded-full ${
          active ? "bg-[var(--accent-phone)] animate-converge" : "bg-[var(--border)]"
        }`}
        style={active ? ({ "--from-x": "24px" } as React.CSSProperties) : undefined}
      />
    </div>
  );
}
