"use client";

import { useEffect, useRef, useState } from "react";
import { Panel } from "@/components/Panel";
import { StatePill } from "@/components/StatePill";
import { QrPanel } from "@/components/QrPanel";
import { fetchAllTrustedDevices, deleteTrustedDevice } from "@/lib/supabase/devices";
import { saveTrustedPhone, type TrustedPhone } from "@/lib/storage/trustedPhone";
import type { TrustedDeviceRow } from "@/lib/supabase/schemas";

const POLL_INTERVAL_MS = 2000;

function toTrustedPhone(device: TrustedDeviceRow): TrustedPhone {
  return {
    deviceId: device.device_id,
    deviceLabel: device.device_label,
    publicKeyJwk: device.public_key_jwk as unknown as JsonWebKey,
    linkedAt: new Date().toISOString(),
  };
}

function relativeTime(iso: string): string {
  const seconds = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

export function PhonesPanel({
  trustedPhone,
  onSelect,
  onDeactivate,
  approvalInProgress,
}: {
  trustedPhone: TrustedPhone | undefined;
  onSelect: (phone: TrustedPhone) => void;
  /** Clears the local "active phone" pointer without deleting the device from Supabase —
   *  used both by the standalone "Deactivate" button and after an active device is unlinked. */
  onDeactivate: () => void;
  /** True while a decrypt approval QR is on screen elsewhere on the page — only one QR
   *  should ever be visible at once, otherwise people scan the wrong one. */
  approvalInProgress: boolean;
}) {
  const [devices, setDevices] = useState<TrustedDeviceRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [linking, setLinking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [unlinkingId, setUnlinkingId] = useState<string | null>(null);

  const knownIdsRef = useRef<Set<string>>(new Set());
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  async function refresh(): Promise<TrustedDeviceRow[]> {
    const rows = await fetchAllTrustedDevices();
    setDevices(rows);
    return rows;
  }

  useEffect(() => {
    (async () => {
      try {
        const rows = await refresh();
        knownIdsRef.current = new Set(rows.map((d) => d.device_id));
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load linked phones.");
      } finally {
        setLoading(false);
      }
    })();
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, []);

  // Never let this panel's "link a phone" QR stay up while a decrypt-approval QR is
  // showing elsewhere on the page — that's exactly what causes people to scan the wrong code.
  useEffect(() => {
    if (approvalInProgress && linking) stopLinking();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [approvalInProgress]);

  function startLinking() {
    setError(null);
    setLinking(true);
    knownIdsRef.current = new Set(devices.map((d) => d.device_id));

    if (pollRef.current) clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const rows = await refresh();
        const newlyEnrolled = rows.find((d) => !knownIdsRef.current.has(d.device_id));
        if (newlyEnrolled) {
          const phone = toTrustedPhone(newlyEnrolled);
          await saveTrustedPhone(phone);
          onSelect(phone);
          stopLinking();
        }
      } catch {
        // Transient network hiccups shouldn't kill the poll — next tick will retry.
      }
    }, POLL_INTERVAL_MS);
  }

  function stopLinking() {
    setLinking(false);
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }

  async function handleUsePhone(device: TrustedDeviceRow) {
    const phone = toTrustedPhone(device);
    await saveTrustedPhone(phone);
    onSelect(phone);
  }

  async function handleUnlink(device: TrustedDeviceRow) {
    if (!confirm(`Unlink "${device.device_label}"? You'll need to scan the QR code again to use it.`)) {
      return;
    }
    setUnlinkingId(device.device_id);
    setError(null);
    try {
      await deleteTrustedDevice(device.device_id);
      if (trustedPhone?.deviceId === device.device_id) {
        onDeactivate();
      }
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to unlink phone.");
    } finally {
      setUnlinkingId(null);
    }
  }

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const linkUrl = `${origin}/setup-phone`;

  return (
    <Panel className="mb-6 p-5 border-[var(--accent-phone)]/30">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold">Authorized signers</h2>
          <p className="mt-1 text-sm text-[var(--muted)]">
            Your iPhone co-signs every withdrawal with Face ID. Authorize it once, use it every
            time.
          </p>
        </div>
        <button
          onClick={linking ? stopLinking : startLinking}
          disabled={approvalInProgress}
          title={approvalInProgress ? "Finish the current approval first" : undefined}
          className="shrink-0 rounded-xl border border-[var(--accent-phone)]/40 px-4 py-2.5 text-sm font-semibold text-[var(--accent-phone)] hover:bg-[var(--accent-phone)]/10 transition-colors disabled:opacity-40"
        >
          {linking ? "Cancel" : "+ Add a signer"}
        </button>
      </div>

      {linking && (
        <div className="mt-5 flex flex-col items-center gap-3 rounded-xl border border-[var(--accent-phone)]/30 bg-[var(--accent-phone)]/[0.05] p-5 animate-float-in">
          <p className="text-sm font-semibold uppercase tracking-wide text-[var(--accent-phone)]">
            Scan this to authorize a new signer
          </p>
          <QrPanel url={linkUrl} />
          <ol className="list-decimal space-y-1 pl-5 text-sm text-[var(--muted)]">
            <li>Open the Camera app on the iPhone</li>
            <li>Point it at this code and tap the banner that appears</li>
            <li>Tap the button on the page and confirm with Face ID</li>
          </ol>
          <p className="text-xs text-[var(--muted)]">
            This page updates on its own once the phone is done — no need to come back and click
            anything.
          </p>
          <StatePill label="Waiting for signer…" tone="progress" />
        </div>
      )}

      {approvalInProgress && !linking && (
        <p className="mt-3 text-xs text-[var(--accent-warn)]">
          A withdrawal approval is in progress below — finish or cancel it before authorizing a
          new signer.
        </p>
      )}

      {error && (
        <p className="mt-4 rounded-lg bg-[var(--accent-danger)]/10 px-3 py-2 text-sm text-[var(--accent-danger)]">
          {error}
        </p>
      )}

      {!loading && devices.length === 0 && !linking && (
        <p className="mt-4 text-sm text-[var(--muted)]">
          No signers authorized yet. Click &quot;+ Add a signer&quot; above to get started.
        </p>
      )}

      {devices.length > 0 && (
        <ul className="mt-5 flex flex-col gap-2">
          {devices.map((device) => {
            const active = trustedPhone?.deviceId === device.device_id;
            return (
              <li
                key={device.device_id}
                className={`flex items-center justify-between rounded-xl border px-4 py-3 transition-colors ${
                  active
                    ? "border-[var(--accent-phone)]/50 bg-[var(--accent-phone)]/[0.08]"
                    : "border-[var(--border)]"
                }`}
              >
                <button
                  onClick={() => handleUsePhone(device)}
                  disabled={active}
                  className="flex-1 text-left"
                >
                  <p className="text-sm font-medium">{device.device_label}</p>
                  <p className="text-xs text-[var(--muted)]">
                    Linked {relativeTime(device.created_at)}
                  </p>
                </button>
                <div className="flex items-center gap-3">
                  {active ? (
                    <>
                      <StatePill label="Active" tone="success" />
                      <button
                        onClick={onDeactivate}
                        className="text-xs text-[var(--muted)] hover:text-[var(--foreground)]"
                      >
                        Deactivate
                      </button>
                    </>
                  ) : (
                    <button
                      onClick={() => handleUsePhone(device)}
                      className="text-xs text-[var(--accent-phone)] hover:underline"
                    >
                      Use this signer
                    </button>
                  )}
                  <button
                    onClick={() => handleUnlink(device)}
                    disabled={unlinkingId === device.device_id}
                    className="text-xs text-[var(--muted)] hover:text-[var(--accent-danger)] disabled:opacity-40"
                  >
                    {unlinkingId === device.device_id ? "Unlinking…" : "Unlink"}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
