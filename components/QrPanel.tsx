"use client";

import { QRCodeSVG } from "qrcode.react";

export function QrPanel({ url }: { url: string }) {
  return (
    <div className="flex flex-col items-center gap-3">
      <div className="rounded-2xl bg-white p-4">
        <QRCodeSVG value={url} size={200} level="M" />
      </div>
      <p className="max-w-[220px] break-all text-center font-mono-tech text-[10px] text-[var(--muted)]">
        {url}
      </p>
    </div>
  );
}
