"use client";

import { useEffect, useState } from "react";

export function CountdownTimer({
  expiresAt,
  onExpire,
  totalSeconds = 60,
}: {
  expiresAt: string;
  onExpire?: () => void;
  /** Full duration of the countdown, used only to size the progress ring accurately for
   *  windows longer than the default 60s (e.g. Treasury's multi-approver TTL). */
  totalSeconds?: number;
}) {
  const [remainingMs, setRemainingMs] = useState(() => new Date(expiresAt).getTime() - Date.now());

  useEffect(() => {
    const interval = setInterval(() => {
      const next = new Date(expiresAt).getTime() - Date.now();
      setRemainingMs(next);
      if (next <= 0) {
        clearInterval(interval);
        onExpire?.();
      }
    }, 250);
    return () => clearInterval(interval);
  }, [expiresAt, onExpire]);

  const clampedSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const fraction = Math.max(0, Math.min(1, remainingMs / (totalSeconds * 1000)));
  const isLow = clampedSeconds <= 10;
  const display =
    clampedSeconds >= 90
      ? `${Math.floor(clampedSeconds / 60)}:${String(clampedSeconds % 60).padStart(2, "0")}`
      : `${clampedSeconds}s`;

  return (
    <div className="flex items-center gap-3">
      <svg width="40" height="40" viewBox="0 0 40 40" className="shrink-0 -rotate-90">
        <circle cx="20" cy="20" r="17" fill="none" stroke="var(--border)" strokeWidth="3" />
        <circle
          cx="20"
          cy="20"
          r="17"
          fill="none"
          stroke={isLow ? "var(--accent-danger)" : "var(--accent-phone)"}
          strokeWidth="3"
          strokeLinecap="round"
          strokeDasharray={2 * Math.PI * 17}
          strokeDashoffset={2 * Math.PI * 17 * (1 - fraction)}
          className="transition-all duration-300"
        />
      </svg>
      <div>
        <p
          className={`font-mono-tech text-lg font-semibold ${
            isLow ? "text-[var(--accent-danger)]" : "text-[var(--foreground)]"
          }`}
        >
          {display}
        </p>
        <p className="text-xs text-[var(--muted)]">until expiry</p>
      </div>
    </div>
  );
}
