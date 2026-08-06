"use client";

import { useState } from "react";

export function TechnicalDetails({ title, data }: { title: string; data: unknown }) {
  const [copied, setCopied] = useState(false);
  const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);

  async function handleCopy() {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <details className="group rounded-xl border border-[var(--border)] bg-black/20">
      <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-sm text-[var(--muted)]">
        <span>{title}</span>
        <span className="font-mono-tech text-xs transition-transform group-open:rotate-180">
          ▾
        </span>
      </summary>
      <div className="border-t border-[var(--border)] px-4 py-3">
        <div className="mb-2 flex justify-end">
          <button
            onClick={handleCopy}
            className="rounded-md border border-[var(--border)] px-2 py-1 text-xs text-[var(--muted)] hover:text-[var(--foreground)] hover:border-[var(--accent-kem)]/40 transition-colors"
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className="max-h-64 overflow-auto font-mono-tech text-xs text-[var(--muted)] whitespace-pre-wrap break-all">
          {text}
        </pre>
      </div>
    </details>
  );
}
