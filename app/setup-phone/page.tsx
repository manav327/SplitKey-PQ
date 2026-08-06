"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Panel } from "@/components/Panel";
import { AlgorithmBadge } from "@/components/AlgorithmBadge";
import { StatePill } from "@/components/StatePill";
import { ProgressSteps, type ProgressStep } from "@/components/ProgressSteps";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import {
  isWebAuthnSupported,
  createPasskeyCredential,
  getPasskeyAssertionWithPrf,
} from "@/lib/webauthn/passkey";
import { generateEcdhKeyPair, exportJwk } from "@/lib/crypto/ecdh";
import { wrapPhonePrivateKeyJwk, unwrapPhonePrivateKeyJwk } from "@/lib/package/phoneKeyWrap";
import { randomBytes, bytesToBase64Url, base64UrlToBytes, wipeBytes } from "@/lib/crypto/bytes";
import {
  getPhoneIdentity,
  savePhoneIdentity,
  resetPhoneIdentity,
  type PhoneIdentity,
} from "@/lib/storage/phoneIdentity";
import { uploadTrustedDevice, fetchAllTrustedDevices } from "@/lib/supabase/devices";
import type { TrustedDeviceRow } from "@/lib/supabase/schemas";
import { isSupabaseConfigured } from "@/lib/supabase/client";

const STEPS: ProgressStep[] = [
  { key: "passkey", label: "Confirm with Face ID" },
  { key: "prf", label: "Confirm with Face ID (again)" },
  { key: "key", label: "Create this phone's secret key" },
  { key: "wrap", label: "Lock the key behind Face ID" },
  { key: "upload", label: "Let your Mac know about this phone" },
];

export default function SetupPhonePage() {
  const [supported, setSupported] = useState<boolean | null>(null);
  const [existing, setExisting] = useState<PhoneIdentity | undefined>(undefined);
  const [label, setLabel] = useState("My iPhone");
  const [stepIndex, setStepIndex] = useState(-1);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PhoneIdentity | null>(null);
  const [recoverable, setRecoverable] = useState<TrustedDeviceRow[]>([]);
  const [recoveringId, setRecoveringId] = useState<string | null>(null);
  const [recoverError, setRecoverError] = useState<string | null>(null);

  useEffect(() => {
    // Browser-only feature detection: must run post-mount for SSR hydration safety.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setSupported(isWebAuthnSupported());
    getPhoneIdentity().then(setExisting);
    if (isSupabaseConfigured()) {
      fetchAllTrustedDevices()
        .then((devices) => setRecoverable(devices.filter((d) => d.credential_id)))
        .catch(() => {});
    }
  }, []);

  async function handleRecover(device: TrustedDeviceRow) {
    if (!device.credential_id || !device.prf_salt || !device.private_key_wrap_salt || !device.encrypted_private_key_jwk || !device.private_key_iv) {
      return;
    }
    setRecoveringId(device.device_id);
    setRecoverError(null);
    let prfOutput: Uint8Array | undefined;
    try {
      const assertion = await getPasskeyAssertionWithPrf(
        base64UrlToBytes(device.credential_id),
        base64UrlToBytes(device.prf_salt)
      );
      if (!assertion.prfOutput) {
        throw new Error(
          "Face ID didn't confirm this phone as the original one. Recovery only works on the exact iPhone that first enrolled this passkey."
        );
      }
      prfOutput = assertion.prfOutput;

      const privateKeyJwk = await unwrapPhonePrivateKeyJwk(
        { ciphertext: device.encrypted_private_key_jwk, iv: device.private_key_iv },
        prfOutput,
        base64UrlToBytes(device.private_key_wrap_salt)
      );
      void privateKeyJwk; // only used to prove the unwrap succeeds before trusting this recovery

      const identity: PhoneIdentity = {
        deviceId: device.device_id,
        deviceLabel: device.device_label,
        credentialId: device.credential_id,
        prfSalt: device.prf_salt,
        prfSupported: true,
        privateKeyWrapSalt: device.private_key_wrap_salt,
        encryptedPrivateKeyJwk: device.encrypted_private_key_jwk,
        privateKeyIv: device.private_key_iv,
        publicKeyJwk: device.public_key_jwk as unknown as JsonWebKey,
        createdAt: device.created_at,
      };
      await savePhoneIdentity(identity);
      setExisting(identity);
      setResult(identity);
    } catch (err) {
      setRecoverError(err instanceof Error ? err.message : "Recovery failed.");
    } finally {
      wipeBytes(prfOutput);
      setRecoveringId(null);
    }
  }

  async function handleEnroll() {
    const trimmedLabel = (label || "My iPhone").trim();
    setBusy(true);
    setError(null);
    setStepIndex(0);

    let privateKeyJwk: JsonWebKey | undefined;
    let wrapSourceSecret: Uint8Array | undefined;

    try {
      // Check for a name collision before touching Face ID at all — no point prompting
      // for biometrics twice just to reject the enrollment afterward.
      if (isSupabaseConfigured()) {
        const devices = await fetchAllTrustedDevices();
        if (devices.some((d) => d.device_label.trim().toLowerCase() === trimmedLabel.toLowerCase())) {
          throw new Error(
            `A phone named "${trimmedLabel}" is already linked. Pick a different name, or unlink the existing one from the Mac vault first.`
          );
        }
      }

      // 1. Create the passkey, requesting the PRF extension.
      const { credentialId, prfSupported: prfEnabledAtCreation } = await createPasskeyCredential(
        trimmedLabel
      );

      // 2. Check PRF support with a real assertion — creation only hints at support.
      setStepIndex(1);
      const prfSalt = randomBytes(32);
      let prfOutput: Uint8Array | null = null;
      if (prfEnabledAtCreation) {
        const assertion = await getPasskeyAssertionWithPrf(credentialId, prfSalt);
        prfOutput = assertion.prfOutput;
      }
      const prfSupported = prfOutput !== null;

      // 3. Generate the P-256 phone encryption keypair.
      setStepIndex(2);
      const keyPair = await generateEcdhKeyPair();
      const publicKeyJwk = await exportJwk(keyPair.publicKey);
      privateKeyJwk = await exportJwk(keyPair.privateKey);

      // 4. Wrap the private key with a key derived from PRF output (secure mode) or a
      //    locally stored device secret (compatibility mode — clearly weaker, see README).
      setStepIndex(3);
      const privateKeyWrapSalt = randomBytes(16);
      let compatDeviceSecret: Uint8Array | undefined;
      if (prfSupported && prfOutput) {
        wrapSourceSecret = prfOutput;
      } else {
        compatDeviceSecret = randomBytes(32);
        wrapSourceSecret = compatDeviceSecret;
      }
      const wrapped = await wrapPhonePrivateKeyJwk(privateKeyJwk, wrapSourceSecret, privateKeyWrapSalt);

      const deviceId = crypto.randomUUID();
      const identity: PhoneIdentity = {
        deviceId,
        deviceLabel: trimmedLabel,
        credentialId: bytesToBase64Url(credentialId),
        prfSalt: bytesToBase64Url(prfSalt),
        prfSupported,
        privateKeyWrapSalt: bytesToBase64Url(privateKeyWrapSalt),
        encryptedPrivateKeyJwk: wrapped.ciphertext,
        privateKeyIv: wrapped.iv,
        publicKeyJwk,
        createdAt: new Date().toISOString(),
        ...(compatDeviceSecret ? { compatDeviceSecret: bytesToBase64Url(compatDeviceSecret) } : {}),
      };

      await savePhoneIdentity(identity);

      // 5. Publish the public key + device id. In secure/PRF mode, also publish the
      //    encrypted (never plaintext) private key so this exact phone can recover this
      //    enrollment later via a fresh Face ID assertion, even if this browser's storage
      //    is cleared. Compatibility mode has no server-recoverable equivalent.
      setStepIndex(4);
      if (isSupabaseConfigured()) {
        await uploadTrustedDevice(
          deviceId,
          identity.deviceLabel,
          publicKeyJwk,
          prfSupported
            ? {
                credentialId: identity.credentialId,
                prfSalt: identity.prfSalt,
                privateKeyWrapSalt: identity.privateKeyWrapSalt,
                encryptedPrivateKeyJwk: identity.encryptedPrivateKeyJwk,
                privateKeyIv: identity.privateKeyIv,
              }
            : undefined
        );
      }

      setStepIndex(5);
      setResult(identity);
      setExisting(identity);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enrollment failed.");
    } finally {
      if (privateKeyJwk) {
        // Best-effort: drop references so the wrap key's plaintext form isn't retained.
        privateKeyJwk = undefined;
      }
      wipeBytes(wrapSourceSecret);
      setBusy(false);
    }
  }

  async function handleReset() {
    await resetPhoneIdentity();
    setExisting(undefined);
    setResult(null);
    setStepIndex(-1);
    setError(null);
  }

  return (
    <main className="mx-auto flex w-full max-w-lg flex-1 flex-col px-5 py-10">
      <Link
        href="/"
        className="mb-6 inline-flex items-center gap-1.5 text-sm text-[var(--muted)] hover:text-[var(--foreground)] transition-colors"
      >
        ← Back to home
      </Link>

      <div className="mb-6">
        <p className="font-mono-tech text-xs text-[var(--accent-phone)]">SPLITKEY PQ · AUTHORIZED SIGNER</p>
        <h1 className="font-display mt-1 text-2xl font-medium">Authorize this iPhone</h1>
        <p className="mt-2 text-sm text-[var(--muted)]">
          One tap, then Face ID. That&apos;s it — this phone becomes a co-signer, able to
          approve withdrawals from your vault.
        </p>
      </div>

      <details className="mb-5 group">
        <summary className="cursor-pointer text-xs text-[var(--muted)] hover:text-[var(--foreground)]">
          Technical details
        </summary>
        <div className="mt-2 flex flex-wrap gap-2">
          <AlgorithmBadge label="WebAuthn PRF" tone="phone" />
          <AlgorithmBadge label="P-256 ECDH" tone="phone" />
          <AlgorithmBadge label="AES-256-GCM" tone="neutral" />
        </div>
      </details>

      {supported === false && (
        <Panel className="mb-5 p-4 border-[var(--accent-danger)]/40">
          <StatePill label="WebAuthn not supported" tone="danger" />
          <p className="mt-2 text-sm text-[var(--muted)]">
            This browser doesn&apos;t support WebAuthn passkeys. Use Safari on an iPhone/iPad
            running a recent iOS version.
          </p>
        </Panel>
      )}

      {existing && !result && (
        <Panel className="mb-5 p-5">
          <StatePill label="Already authorized" tone="success" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            <span className="text-[var(--foreground)]">{existing.deviceLabel}</span> is ready to
            co-sign. Go back to the Mac and pick this phone from &quot;Authorized signers&quot;.
          </p>
          {!existing.prfSupported && (
            <p className="mt-2 text-xs text-[var(--accent-warn)]">
              Face ID is still required every time, but this phone uses a slightly weaker backup
              mode. See &quot;Technical details&quot; above.
            </p>
          )}
          <button
            onClick={handleReset}
            className="mt-4 rounded-lg border border-[var(--border)] px-3 py-2 text-sm text-[var(--muted)] hover:text-[var(--foreground)] hover:border-[var(--accent-danger)]/40 transition-colors"
          >
            Authorize as a different phone
          </button>
        </Panel>
      )}

      {!existing && !result && recoverable.length > 0 && (
        <Panel className="mb-5 p-5 border-[var(--accent-phone)]/30">
          <StatePill label="Already-authorized signers found" tone="warning" />
          <p className="mt-2 text-sm text-[var(--muted)]">
            This browser doesn&apos;t remember authorizing a phone, but the vault already knows
            about one of these. If this is the same iPhone, recover it instead of creating a
            new one.
          </p>
          <ul className="mt-4 flex flex-col gap-2">
            {recoverable.map((device) => (
              <li
                key={device.device_id}
                className="flex items-center justify-between rounded-xl border border-[var(--border)] px-4 py-3"
              >
                <span className="text-sm font-medium">{device.device_label}</span>
                <button
                  onClick={() => handleRecover(device)}
                  disabled={recoveringId !== null}
                  className="rounded-lg border border-[var(--accent-phone)]/40 px-3 py-1.5 text-xs font-semibold text-[var(--accent-phone)] hover:bg-[var(--accent-phone)]/10 transition-colors disabled:opacity-40"
                >
                  {recoveringId === device.device_id ? "Confirming with Face ID…" : "This is me — recover with Face ID"}
                </button>
              </li>
            ))}
          </ul>
          {recoverError && (
            <p className="mt-3 rounded-lg bg-[var(--accent-danger)]/10 px-3 py-2 text-xs text-[var(--accent-danger)]">
              {recoverError}
            </p>
          )}
          <p className="mt-3 text-xs text-[var(--muted)]">
            Not one of these? Authorize a new phone below instead.
          </p>
        </Panel>
      )}

      {!existing && supported !== false && (
        <Panel className="mb-5 p-5">
          <label className="block text-sm text-[var(--muted)] mb-2">
            What do you want to call this signer?
          </label>
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            disabled={busy}
            className="mb-4 w-full rounded-lg border border-[var(--border)] bg-black/20 px-3 py-2 text-sm outline-none focus:border-[var(--accent-phone)]/50"
            placeholder="My iPhone"
          />
          <button
            onClick={handleEnroll}
            disabled={busy || supported === null}
            className="w-full rounded-xl bg-[var(--accent-phone)] px-4 py-3 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:opacity-40"
          >
            {busy ? "Waiting for Face ID…" : "Authorize with Face ID"}
          </button>
          <p className="mt-3 text-center text-xs text-[var(--muted)]">
            You&apos;ll be asked to confirm with Face ID twice — that&apos;s normal.
          </p>

          {stepIndex >= 0 && (
            <div className="mt-5">
              <ProgressSteps steps={STEPS} currentIndex={Math.min(stepIndex, STEPS.length - 1)} errored={!!error} />
            </div>
          )}

          {error && (
            <p className="mt-4 rounded-lg bg-[var(--accent-danger)]/10 px-3 py-2 text-sm text-[var(--accent-danger)]">
              {error}
            </p>
          )}
        </Panel>
      )}

      {result && (
        <Panel className="mb-5 p-5 border-[var(--accent-phone)]/30 animate-float-in text-center">
          <StatePill label="✓ You're authorized" tone="success" />
          <p className="mt-4 text-base font-medium">
            Go back to your Mac now — it already sees this phone as an authorized signer.
          </p>
          {!result.prfSupported && (
            <p className="mt-3 text-xs text-[var(--accent-warn)] leading-relaxed">
              Face ID is still required every time you approve a withdrawal. This phone just
              uses a slightly weaker backup mode instead of the strongest one — see
              &quot;Technical details&quot; below if you&apos;re curious.
            </p>
          )}
          <div className="mt-4 text-left">
            <TechnicalDetails
              title="Technical details"
              data={{
                deviceId: result.deviceId,
                deviceLabel: result.deviceLabel,
                mode: result.prfSupported ? "PRF secure mode" : "compatibility mode",
                publicKeyJwk: result.publicKeyJwk,
              }}
            />
          </div>
        </Panel>
      )}

      {!isSupabaseConfigured() && (
        <p className="mt-2 text-xs text-[var(--accent-warn)]">
          Supabase isn&apos;t configured (NEXT_PUBLIC_SUPABASE_URL / ANON_KEY). Enrollment will
          be saved locally but not published for the Mac to find.
        </p>
      )}
    </main>
  );
}
