"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Panel } from "@/components/Panel";
import { AlgorithmBadge } from "@/components/AlgorithmBadge";
import { StatePill } from "@/components/StatePill";
import { CryptoCard } from "@/components/CryptoCard";
import { KeyConvergence } from "@/components/KeyConvergence";
import { CountdownTimer } from "@/components/CountdownTimer";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { QrPanel } from "@/components/QrPanel";
import { PhonesPanel } from "@/components/PhonesPanel";
import { UsageGuide } from "@/components/UsageGuide";
import { ProgressSteps, type ProgressStep } from "@/components/ProgressSteps";
import { ShieldIcon, FaceIdIcon } from "@/components/icons";

import { ensureMacIdentity, getMacIdentity, resetMacIdentity, type MacIdentity } from "@/lib/storage/macIdentity";
import { getTrustedPhone, resetTrustedPhone, type TrustedPhone } from "@/lib/storage/trustedPhone";
import { isSupabaseConfigured } from "@/lib/supabase/client";

import { encryptFileToPackage, MAX_DEMO_FILE_SIZE_BYTES } from "@/lib/package/encrypt";
import { downloadPackage, importPackageFromFile } from "@/lib/package/spq";
import { decryptMacShare, decryptFile, reconstructFileKey, PackageAuthenticationError } from "@/lib/package/decrypt";
import { generateMacSessionKeyPair, decryptShareFromTransport } from "@/lib/package/transport";
import { exportJwk } from "@/lib/crypto/ecdh";
import { wipeBytes } from "@/lib/crypto/bytes";
import { formatFingerprintForDisplay } from "@/lib/package/fingerprint";
import type { SplitKeyPackage } from "@/lib/package/schema";

import {
  createApprovalSession,
  subscribeToSession,
  markSessionUsed,
} from "@/lib/supabase/sessions";
import type { ApprovalSessionRow } from "@/lib/supabase/schemas";

type DecryptPhase =
  | "idle"
  | "importing"
  | "package-integrity-failure"
  | "mac-share-recovered"
  | "awaiting-phone"
  | "phone-share-received"
  | "reconstructing"
  | "file-decrypted"
  | "request-denied"
  | "request-expired";

const DECRYPT_STEPS: ProgressStep[] = [
  { key: "import", label: "Present deposit + recover vault share A" },
  { key: "request", label: "Request signer approval" },
  { key: "faceid", label: "Face ID verified on iPhone" },
  { key: "share", label: "Signer share B received" },
  { key: "reconstruct", label: "Reconstruct AES-256 key (A ⊕ B)" },
  { key: "decrypt", label: "Release document" },
];

function decryptStepIndex(phase: DecryptPhase): number {
  switch (phase) {
    case "idle":
    case "importing":
    case "package-integrity-failure":
      return 0;
    case "mac-share-recovered":
      return 1;
    case "awaiting-phone":
      return 2;
    case "phone-share-received":
      return 3;
    case "reconstructing":
      return 4;
    case "file-decrypted":
      return 5;
    case "request-denied":
    case "request-expired":
      return 2;
    default:
      return 0;
  }
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export default function VaultPage() {
  const [loading, setLoading] = useState(true);
  const [macIdentity, setMacIdentity] = useState<MacIdentity | undefined>(undefined);
  const [trustedPhone, setTrustedPhone] = useState<TrustedPhone | undefined>(undefined);

  // --- Encrypt flow state ---
  const [encryptFile, setEncryptFile] = useState<File | null>(null);
  const [encrypting, setEncrypting] = useState(false);
  const [encryptError, setEncryptError] = useState<string | null>(null);
  const [encryptedPackage, setEncryptedPackage] = useState<SplitKeyPackage | null>(null);

  // --- Decrypt flow state ---
  const [decryptPhase, setDecryptPhase] = useState<DecryptPhase>("idle");
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [importedPkg, setImportedPkg] = useState<SplitKeyPackage | null>(null);
  const [session, setSession] = useState<ApprovalSessionRow | null>(null);
  const [decryptedFile, setDecryptedFile] = useState<{ blob: Blob; filename: string } | null>(null);

  const macShareARef = useRef<Uint8Array | null>(null);
  const macSessionPrivateKeyRef = useRef<CryptoKey | null>(null);
  const unsubscribeRef = useRef<(() => void) | null>(null);
  // Mirrors importedPkg but updates synchronously (unlike React state) so the realtime
  // session-update handler always sees the package from the import that's actually in
  // flight, even when the approval request fires in the same tick as the import.
  const importedPkgRef = useRef<SplitKeyPackage | null>(null);

  useEffect(() => {
    (async () => {
      const [identity, phone] = await Promise.all([getMacIdentity(), getTrustedPhone()]);
      setMacIdentity(identity);
      setTrustedPhone(phone);
      setLoading(false);
    })();
    return () => {
      unsubscribeRef.current?.();
    };
  }, []);

  async function handleGenerateMacIdentity() {
    const identity = await ensureMacIdentity();
    setMacIdentity(identity);
  }

  async function handleResetMacIdentity() {
    await resetMacIdentity();
    setMacIdentity(undefined);
  }

  async function handleResetTrustedPhone() {
    await resetTrustedPhone();
    setTrustedPhone(undefined);
  }

  async function handleResetDemo() {
    unsubscribeRef.current?.();
    await Promise.all([resetMacIdentity(), resetTrustedPhone()]);
    setMacIdentity(undefined);
    setTrustedPhone(undefined);
    setEncryptFile(null);
    setEncryptedPackage(null);
    setEncryptError(null);
    setDecryptPhase("idle");
    setDecryptError(null);
    setImportedPkg(null);
    importedPkgRef.current = null;
    setSession(null);
    setDecryptedFile(null);
    macShareARef.current = null;
    macSessionPrivateKeyRef.current = null;
  }

  // --- Encrypt handlers ---

  async function handleEncrypt() {
    if (!encryptFile || !macIdentity || !trustedPhone) return;
    setEncrypting(true);
    setEncryptError(null);
    setEncryptedPackage(null);
    try {
      const pkg = await encryptFileToPackage({
        file: encryptFile,
        macPublicKey: macIdentity.publicKey,
        phonePublicKeyJwk: trustedPhone.publicKeyJwk,
        phoneDeviceId: trustedPhone.deviceId,
      });
      setEncryptedPackage(pkg);
    } catch (err) {
      setEncryptError(err instanceof Error ? err.message : "Encryption failed.");
    } finally {
      setEncrypting(false);
    }
  }

  // --- Decrypt handlers ---

  async function handleImportPackage(file: File) {
    if (!macIdentity) return;
    setDecryptError(null);
    setDecryptedFile(null);
    setSession(null);
    setDecryptPhase("importing");
    try {
      const { pkg, fingerprintValid } = await importPackageFromFile(file);
      if (!fingerprintValid) {
        setDecryptPhase("package-integrity-failure");
        setDecryptError(
          "Package integrity failure: recomputed fingerprint doesn't match. This file was edited after it was created."
        );
        return;
      }
      importedPkgRef.current = pkg;
      setImportedPkg(pkg);

      const shareA = await decryptMacShare(pkg, macIdentity.privateKey);
      macShareARef.current = shareA;
      setDecryptPhase("mac-share-recovered");

      // Go straight to the QR code — no separate click needed. The approval always targets
      // the specific phone this package was encrypted for (see handleRequestApproval),
      // regardless of which phone is currently marked "active" on the Mac.
      await handleRequestApproval(pkg);
    } catch (err) {
      setDecryptPhase("package-integrity-failure");
      if (err instanceof PackageAuthenticationError) {
        setDecryptError(
          "AES-GCM authentication failed. Package rejected. Either it was tampered with, or it wasn't encrypted for this Mac's identity."
        );
      } else {
        setDecryptError(err instanceof Error ? err.message : "Failed to import package.");
      }
    }
  }

  const handleSessionUpdate = useCallback(
    async (row: ApprovalSessionRow) => {
      setSession(row);

      if (row.status === "denied") {
        setDecryptPhase("request-denied");
        unsubscribeRef.current?.();
        return;
      }

      if (row.status === "expired") {
        setDecryptPhase("request-expired");
        unsubscribeRef.current?.();
        return;
      }

      if (row.status === "approved") {
        if (!row.response_payload) {
          // Attack Lab: status flipped to "approved" without supplying the encrypted phone share.
          setDecryptError(
            "Approval state changed, but required phone share is missing. Decryption remains impossible."
          );
          return;
        }
        if (!macShareARef.current || !macSessionPrivateKeyRef.current) return;

        setDecryptPhase("phone-share-received");
        try {
          const shareB = await decryptShareFromTransport(
            row.response_payload,
            macSessionPrivateKeyRef.current
          );
          setDecryptPhase("reconstructing");

          const fileKey = reconstructFileKey(macShareARef.current, shareB);
          wipeBytes(shareB);

          if (!importedPkgRef.current) throw new Error("Package no longer available.");
          const decrypted = await decryptFile(importedPkgRef.current, fileKey);
          wipeBytes(fileKey);
          wipeBytes(macShareARef.current);
          macShareARef.current = null;

          const blob = new Blob([decrypted.bytes as unknown as BlobPart], {
            type: decrypted.mimeType,
          });
          setDecryptedFile({ blob, filename: decrypted.filename });
          setDecryptPhase("file-decrypted");

          await markSessionUsed(row.id, row.capability);
          unsubscribeRef.current?.();
        } catch (err) {
          setDecryptPhase("package-integrity-failure");
          setDecryptError(
            err instanceof PackageAuthenticationError
              ? err.message
              : err instanceof Error
              ? err.message
              : "Reconstruction failed."
          );
        }
      }
    },
    []
  );

  async function handleRequestApproval(pkgOverride?: SplitKeyPackage) {
    const pkg = pkgOverride ?? importedPkg;
    if (!pkg || !macShareARef.current) return;
    setDecryptError(null);
    try {
      // The approval must always target the exact phone this package's share was wrapped
      // for (baked in at encryption time as metadata.phoneDeviceId) — never "whichever
      // phone happens to be active right now". Otherwise switching the active phone after
      // encrypting a file makes that file permanently undecryptable.
      const macSessionKeyPair = await generateMacSessionKeyPair();
      macSessionPrivateKeyRef.current = macSessionKeyPair.privateKey;
      const macSessionPublicKeyJwk = await exportJwk(macSessionKeyPair.publicKey);

      const row = await createApprovalSession({
        deviceId: pkg.metadata.phoneDeviceId,
        packageFingerprint: pkg.fingerprint,
        filename: pkg.metadata.filename,
        fileSize: pkg.metadata.originalSize,
        requestPayload: {
          encryptedPhoneShare: pkg.phoneShare.encryptedShare,
          phoneShareIv: pkg.phoneShare.iv,
          phoneShareSalt: pkg.phoneShare.salt,
          packageMacEphemeralPublicKeyJwk: pkg.phoneShare.ephemeralPublicKeyJwk,
          macSessionPublicKeyJwk: macSessionPublicKeyJwk as unknown as Record<string, unknown>,
        },
      });

      setSession(row);
      setDecryptPhase("awaiting-phone");
      unsubscribeRef.current = subscribeToSession(row.id, handleSessionUpdate);
    } catch (err) {
      setDecryptError(err instanceof Error ? err.message : "Failed to create approval session.");
    }
  }

  function handleSessionExpiredLocally() {
    if (decryptPhase === "awaiting-phone") {
      setDecryptPhase("request-expired");
      unsubscribeRef.current?.();
    }
  }

  function handleDownloadDecrypted() {
    if (!decryptedFile) return;
    const url = URL.createObjectURL(decryptedFile.blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = decryptedFile.filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function resetDecryptFlow() {
    unsubscribeRef.current?.();
    setDecryptPhase("idle");
    setDecryptError(null);
    setImportedPkg(null);
    importedPkgRef.current = null;
    setSession(null);
    setDecryptedFile(null);
    macShareARef.current = null;
    macSessionPrivateKeyRef.current = null;
  }

  const macCardActive =
    decryptPhase === "mac-share-recovered" ||
    decryptPhase === "awaiting-phone" ||
    decryptPhase === "reconstructing" ||
    decryptPhase === "file-decrypted";
  const phoneCardActive =
    decryptPhase === "phone-share-received" ||
    decryptPhase === "reconstructing" ||
    decryptPhase === "file-decrypted";

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const approveUrl = session ? `${origin}/approve/${session.id}?cap=${session.capability}` : "";

  return (
    <main className="mx-auto w-full max-w-4xl flex-1 px-5 py-10">
      <Link
        href="/"
        className="mb-6 inline-flex items-center gap-1.5 text-sm text-[var(--muted)] hover:text-[var(--foreground)] transition-colors"
      >
        ← Back to home
      </Link>

      <div className="mb-8 flex items-start justify-between gap-4">
        <div>
          <p className="font-mono-tech text-xs text-[var(--accent-kem)]">SPLITKEY PQ · PRIVATE VAULT</p>
          <h1 className="font-display mt-1 text-2xl font-medium">Vault</h1>
          <div className="mt-3 flex flex-wrap gap-2">
            <AlgorithmBadge label="ML-KEM-768" tone="kem" />
            <AlgorithmBadge label="AES-256-GCM" tone="neutral" />
            <AlgorithmBadge label="P-256 ECDH" tone="phone" />
            <AlgorithmBadge label="HKDF-SHA-256" tone="neutral" />
          </div>
        </div>
        <button
          onClick={() => {
            if (confirm("Reset all local demo state (Mac identity, authorized signer)?")) {
              handleResetDemo();
            }
          }}
          className="shrink-0 rounded-lg border border-[var(--border)] px-3 py-2 text-xs text-[var(--muted)] hover:text-[var(--accent-danger)] hover:border-[var(--accent-danger)]/40 transition-colors"
        >
          Reset demo
        </button>
      </div>

      <UsageGuide macIdentityReady={!!macIdentity} phoneLinked={!!trustedPhone} />

      {!isSupabaseConfigured() && (
        <Panel className="mb-6 p-4 border-[var(--accent-warn)]/30">
          <StatePill label="Supabase not configured" tone="warning" />
          <p className="mt-2 text-sm text-[var(--muted)]">
            Set NEXT_PUBLIC_SUPABASE_URL and NEXT_PUBLIC_SUPABASE_ANON_KEY to enable signer
            enrollment lookup and realtime approval sessions.
          </p>
        </Panel>
      )}

      <div className="mb-6 flex flex-col gap-4 sm:flex-row">
        <CryptoCard
          icon={<ShieldIcon />}
          title="ML-KEM-768"
          subtitle="Quantum-safe vault share"
          tone="kem"
          active={macCardActive}
          statusLine={
            macIdentity
              ? `Identity ready · created ${new Date(macIdentity.createdAt).toLocaleString()}`
              : "Vault identity missing"
          }
        />
        <CryptoCard
          icon={<FaceIdIcon />}
          title="iPhone Passkey"
          subtitle="Face ID-verified co-signer share"
          tone="phone"
          active={phoneCardActive}
          statusLine={
            trustedPhone ? `${trustedPhone.deviceLabel} authorized` : "Co-signer missing"
          }
        />
      </div>

      {(decryptPhase === "reconstructing" || decryptPhase === "file-decrypted") && (
        <div className="mb-6">
          <KeyConvergence active label="Vault key reconstructed" />
        </div>
      )}

      {!macIdentity && !loading && (
        <Panel className="mb-6 p-5 border-[var(--accent-kem)]/30">
          <StatePill label="Vault identity missing" tone="warning" />
          <p className="mt-2 text-sm text-[var(--muted)]">
            Generate this Mac&apos;s ML-KEM-768 vault identity. The private key never leaves
            this browser&apos;s IndexedDB.
          </p>
          <button
            onClick={handleGenerateMacIdentity}
            className="mt-4 rounded-xl bg-[var(--accent-kem)] px-4 py-2.5 text-sm font-semibold text-black hover:opacity-90 transition-opacity"
          >
            Generate vault identity
          </button>
        </Panel>
      )}

      {macIdentity && !loading && (
        <PhonesPanel
          trustedPhone={trustedPhone}
          onSelect={setTrustedPhone}
          onDeactivate={handleResetTrustedPhone}
          approvalInProgress={decryptPhase === "awaiting-phone"}
        />
      )}

      {macIdentity && (
        <details className="mb-6 group">
          <summary className="cursor-pointer text-xs text-[var(--muted)] hover:text-[var(--foreground)]">
            Vault identity management
          </summary>
          <div className="mt-2 flex gap-2">
            <button
              onClick={handleResetMacIdentity}
              className="rounded-lg border border-[var(--border)] px-3 py-1.5 text-xs text-[var(--muted)] hover:text-[var(--accent-danger)]"
            >
              Reset vault identity
            </button>
          </div>
        </details>
      )}

      {/* ---------------- ENCRYPT / DEPOSIT PANEL ---------------- */}
      <Panel className="mb-6 p-5">
        <h2 className="text-lg font-semibold">Deposit a document</h2>
        <p className="mt-1 text-sm text-[var(--muted)]">
          Splits a fresh AES-256 key across a quantum-safe vault share and a Face ID-verified
          co-signer share — like a two-key safety deposit box.
        </p>

        <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center">
          <input
            type="file"
            onChange={(e) => setEncryptFile(e.target.files?.[0] ?? null)}
            disabled={!macIdentity || !trustedPhone}
            className="block w-full text-sm text-[var(--muted)] file:mr-4 file:rounded-lg file:border file:border-[var(--border)] file:bg-black/20 file:px-3 file:py-2 file:text-sm file:text-[var(--foreground)] disabled:opacity-40"
          />
          <button
            onClick={handleEncrypt}
            disabled={!encryptFile || !macIdentity || !trustedPhone || encrypting}
            className="shrink-0 rounded-xl bg-[var(--accent-kem)] px-4 py-2.5 text-sm font-semibold text-black hover:opacity-90 transition-opacity disabled:opacity-40"
          >
            {encrypting ? "Sealing in the vault…" : "Deposit"}
          </button>
        </div>
        <p className="mt-2 text-xs text-[var(--muted)]">
          Demo cap: {MAX_DEMO_FILE_SIZE_BYTES / 1024 / 1024} MB.
        </p>

        {encryptError && (
          <p className="mt-3 rounded-lg bg-[var(--accent-danger)]/10 px-3 py-2 text-sm text-[var(--accent-danger)]">
            {encryptError}
          </p>
        )}

        {encryptedPackage && (
          <div className="mt-5 rounded-xl border border-[var(--accent-kem)]/30 bg-[var(--accent-kem)]/[0.05] p-4 animate-float-in">
            <StatePill label="Deposit secured" tone="success" />
            <dl className="mt-3 grid grid-cols-2 gap-2 text-sm">
              <dt className="text-[var(--muted)]">Filename</dt>
              <dd className="font-mono-tech text-xs">{encryptedPackage.metadata.filename}</dd>
              <dt className="text-[var(--muted)]">Size</dt>
              <dd className="font-mono-tech text-xs">
                {formatBytes(encryptedPackage.metadata.originalSize)}
              </dd>
              <dt className="text-[var(--muted)]">Fingerprint</dt>
              <dd className="font-mono-tech text-xs">
                {formatFingerprintForDisplay(encryptedPackage.fingerprint)}
              </dd>
            </dl>
            <button
              onClick={() => downloadPackage(encryptedPackage)}
              className="mt-4 rounded-lg border border-[var(--accent-kem)]/40 px-3 py-2 text-sm text-[var(--accent-kem)] hover:bg-[var(--accent-kem)]/10 transition-colors"
            >
              Download sealed deposit (.spq)
            </button>
            <div className="mt-3">
              <TechnicalDetails title="Deposit receipt JSON" data={encryptedPackage} />
            </div>
          </div>
        )}
      </Panel>

      {/* ---------------- DECRYPT / WITHDRAW PANEL ---------------- */}
      <Panel className="mb-6 p-5">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Withdraw a document</h2>
          {decryptPhase !== "idle" && (
            <button
              onClick={resetDecryptFlow}
              className="text-xs text-[var(--muted)] hover:text-[var(--foreground)]"
            >
              Start over
            </button>
          )}
        </div>

        {decryptPhase === "idle" && (
          <div className="mt-4">
            <input
              type="file"
              accept=".spq,application/json"
              disabled={!macIdentity}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleImportPackage(file);
              }}
              className="block w-full text-sm text-[var(--muted)] file:mr-4 file:rounded-lg file:border file:border-[var(--border)] file:bg-black/20 file:px-3 file:py-2 file:text-sm file:text-[var(--foreground)] disabled:opacity-40"
            />
          </div>
        )}

        {decryptPhase !== "idle" && (
          <div className="mt-5 grid gap-6 sm:grid-cols-[1fr_auto]">
            <div>
              <ProgressSteps
                steps={DECRYPT_STEPS}
                currentIndex={decryptStepIndex(decryptPhase)}
                errored={
                  decryptPhase === "package-integrity-failure" ||
                  decryptPhase === "request-denied" ||
                  decryptPhase === "request-expired"
                }
              />

              {decryptError && (
                <p className="mt-4 rounded-lg bg-[var(--accent-danger)]/10 px-3 py-2 text-sm text-[var(--accent-danger)]">
                  {decryptError}
                </p>
              )}

              {decryptPhase === "request-denied" && (
                <p className="mt-3 text-sm text-[var(--accent-danger)]">Withdrawal denied.</p>
              )}
              {decryptPhase === "request-expired" && (
                <p className="mt-3 text-sm text-[var(--accent-danger)]">
                  Request expired. Present the deposit again to retry.
                </p>
              )}

              {importedPkg && (
                <div className="mt-4 rounded-lg border border-[var(--border)] bg-black/20 p-3 text-sm">
                  <p className="text-[var(--muted)]">
                    File: <span className="font-mono-tech text-[var(--foreground)]">{importedPkg.metadata.filename}</span>
                  </p>
                  <p className="text-[var(--muted)]">
                    Fingerprint:{" "}
                    <span className="font-mono-tech text-[var(--foreground)]">
                      {formatFingerprintForDisplay(importedPkg.fingerprint)}
                    </span>
                  </p>
                </div>
              )}

              {decryptPhase === "mac-share-recovered" && (
                <button
                  onClick={() => handleRequestApproval()}
                  className="mt-4 rounded-xl bg-[var(--accent-phone)] px-4 py-2.5 text-sm font-semibold text-black hover:opacity-90 transition-opacity disabled:opacity-40"
                >
                  Retry: request signer approval
                </button>
              )}

              {decryptPhase === "file-decrypted" && decryptedFile && (
                <button
                  onClick={handleDownloadDecrypted}
                  className="mt-4 rounded-xl bg-[var(--accent-key)] px-4 py-2.5 text-sm font-semibold text-black hover:opacity-90 transition-opacity"
                >
                  Download released document
                </button>
              )}
            </div>

            {decryptPhase === "awaiting-phone" && session && (
              <div className="flex flex-col items-center gap-3 rounded-xl border border-[var(--accent-key)]/30 bg-[var(--accent-key)]/[0.05] p-4">
                <p className="text-sm font-semibold uppercase tracking-wide text-[var(--accent-key)]">
                  Scan to authorize THIS withdrawal
                </p>
                <QrPanel url={approveUrl} />
                <p className="text-center text-xs text-[var(--muted)]">
                  Open the Camera app on your iPhone and scan. This is different from the
                  &quot;add a signer&quot; code above.
                </p>
                <CountdownTimer expiresAt={session.expires_at} onExpire={handleSessionExpiredLocally} />
              </div>
            )}
          </div>
        )}
      </Panel>
    </main>
  );
}
