"use client";

import { Suspense, useEffect, useState } from "react";
import { useParams, useSearchParams } from "next/navigation";
import { Panel } from "@/components/Panel";
import { AlgorithmBadge } from "@/components/AlgorithmBadge";
import { StatePill } from "@/components/StatePill";
import { CountdownTimer } from "@/components/CountdownTimer";
import { getPhoneIdentity, type PhoneIdentity } from "@/lib/storage/phoneIdentity";
import {
  fetchSessionByCapability,
  approveSession,
  denySession,
  isSessionExpired,
} from "@/lib/supabase/sessions";
import type { ApprovalSessionRow } from "@/lib/supabase/schemas";
import { getPasskeyAssertionWithPrf, getPlainPasskeyAssertion } from "@/lib/webauthn/passkey";
import { unwrapPhonePrivateKeyJwk } from "@/lib/package/phoneKeyWrap";
import { importEcdhPrivateKey, importEcdhPublicKey, deriveEcdhSharedSecret } from "@/lib/crypto/ecdh";
import { hkdfSha256 } from "@/lib/crypto/hkdf";
import { aesGcmDecrypt } from "@/lib/crypto/aesgcm";
import { base64UrlToBytes, wipeBytes } from "@/lib/crypto/bytes";
import { encryptShareForTransport } from "@/lib/package/transport";

type Phase =
  | "loading"
  | "invalid-link"
  | "not-enrolled"
  | "wrong-phone"
  | "expired"
  | "denied"
  | "used"
  | "ready"
  | "verifying"
  | "approved"
  | "error";

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function ApprovePageInner() {
  const params = useParams<{ sessionId: string }>();
  const searchParams = useSearchParams();
  const capability = searchParams.get("cap") ?? "";
  const sessionId = params.sessionId;

  const [phase, setPhase] = useState<Phase>("loading");
  const [session, setSession] = useState<ApprovalSessionRow | null>(null);
  const [identity, setIdentity] = useState<PhoneIdentity | undefined>(undefined);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const [localIdentity, row] = await Promise.all([
          getPhoneIdentity(),
          fetchSessionByCapability(sessionId, capability),
        ]);
        setIdentity(localIdentity);

        if (!row) {
          setPhase("invalid-link");
          return;
        }
        setSession(row);

        if (row.status === "used") {
          setPhase("used");
          return;
        }
        if (row.status === "denied") {
          setPhase("denied");
          return;
        }
        if (row.status === "approved") {
          setPhase("approved");
          return;
        }
        if (isSessionExpired(row)) {
          setPhase("expired");
          return;
        }
        if (!localIdentity) {
          setPhase("not-enrolled");
          return;
        }
        if (localIdentity.deviceId !== row.device_id) {
          setPhase("wrong-phone");
          return;
        }
        setPhase("ready");
      } catch (err) {
        setErrorMessage(err instanceof Error ? err.message : "Failed to load approval session.");
        setPhase("invalid-link");
      }
    })();
  }, [sessionId, capability]);

  function handleExpire() {
    if (phase === "ready") setPhase("expired");
  }

  async function handleDeny() {
    if (!session) return;
    await denySession(session.id, session.capability);
    setPhase("denied");
  }

  async function handleApprove() {
    if (!session || !identity) return;
    setPhase("verifying");
    setErrorMessage(null);

    let wrapSourceSecret: Uint8Array | undefined;
    let phoneEcdhSharedSecret: Uint8Array | undefined;
    let phoneWrapKey: Uint8Array | undefined;
    let shareB: Uint8Array | undefined;

    try {
      if (identity.prfSupported) {
        const assertion = await getPasskeyAssertionWithPrf(
          base64UrlToBytes(identity.credentialId),
          base64UrlToBytes(identity.prfSalt)
        );
        if (!assertion.prfOutput) {
          throw new Error("Face ID succeeded, but no PRF output was returned. Try again.");
        }
        wrapSourceSecret = assertion.prfOutput;
      } else {
        const verified = await getPlainPasskeyAssertion(base64UrlToBytes(identity.credentialId));
        if (!verified || !identity.compatDeviceSecret) {
          throw new Error("Face ID verification failed.");
        }
        wrapSourceSecret = base64UrlToBytes(identity.compatDeviceSecret);
      }

      const privateKeyJwk = await unwrapPhonePrivateKeyJwk(
        { ciphertext: identity.encryptedPrivateKeyJwk, iv: identity.privateKeyIv },
        wrapSourceSecret,
        base64UrlToBytes(identity.privateKeyWrapSalt)
      );
      const phonePrivateKey = await importEcdhPrivateKey(privateKeyJwk);

      const macEphemeralPublicKey = await importEcdhPublicKey(
        session.request_payload.packageMacEphemeralPublicKeyJwk as unknown as JsonWebKey
      );
      phoneEcdhSharedSecret = await deriveEcdhSharedSecret(phonePrivateKey, macEphemeralPublicKey);
      phoneWrapKey = await hkdfSha256(
        phoneEcdhSharedSecret,
        base64UrlToBytes(session.request_payload.phoneShareSalt),
        "splitkey-pq/phone-share/v1"
      );

      try {
        shareB = await aesGcmDecrypt(
          phoneWrapKey,
          base64UrlToBytes(session.request_payload.encryptedPhoneShare),
          base64UrlToBytes(session.request_payload.phoneShareIv)
        );
      } catch {
        throw new Error(
          "This phone's key doesn't unlock this package's phone share. Wrong phone, or the package is corrupted."
        );
      }

      const responsePayload = await encryptShareForTransport(
        shareB,
        session.request_payload.macSessionPublicKeyJwk as unknown as JsonWebKey
      );

      const ok = await approveSession(session.id, session.capability, responsePayload);
      if (!ok) {
        throw new Error("One-time approval already consumed, or the session expired.");
      }

      setPhase("approved");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Approval failed.");
      setPhase("error");
    } finally {
      wipeBytes(wrapSourceSecret);
      wipeBytes(phoneEcdhSharedSecret);
      wipeBytes(phoneWrapKey);
      wipeBytes(shareB);
    }
  }

  return (
    <main className="mx-auto flex w-full max-w-md flex-1 flex-col px-5 py-10">
      <div className="mb-6 text-center">
        <p className="font-mono-tech text-xs text-[var(--accent-phone)]">SPLITKEY PQ · CO-SIGNER APPROVAL</p>
        <h1 className="font-display mt-1 text-2xl font-medium">Authorize withdrawal</h1>
      </div>

      <div className="mb-5 flex flex-wrap justify-center gap-2">
        <AlgorithmBadge label="WebAuthn PRF" tone="phone" />
        <AlgorithmBadge label="P-256 ECDH" tone="phone" />
        <span className="inline-flex items-center rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-[11px] font-mono-tech text-[var(--muted)]">
          local-only encryption
        </span>
      </div>

      {phase === "loading" && (
        <Panel className="p-6 text-center">
          <StatePill label="Loading session…" tone="progress" />
        </Panel>
      )}

      {phase === "invalid-link" && (
        <Panel className="p-6">
          <StatePill label="Invalid approval link" tone="danger" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            {errorMessage ??
              "This link is missing, malformed, or the session doesn't exist."}
          </p>
        </Panel>
      )}

      {phase === "not-enrolled" && (
        <Panel className="p-6">
          <StatePill label="Not an authorized signer" tone="warning" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            This iPhone hasn&apos;t been authorized as a signer yet.
          </p>
          <a
            href="/setup-phone"
            className="mt-4 inline-block rounded-lg border border-[var(--accent-phone)]/40 px-3 py-2 text-sm text-[var(--accent-phone)]"
          >
            Authorize this iPhone
          </a>
        </Panel>
      )}

      {phase === "wrong-phone" && (
        <Panel className="p-6">
          <StatePill label="Wrong signer" tone="danger" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            This withdrawal request was created for a different authorized signer. This device
            cannot supply the required co-signer share.
          </p>
        </Panel>
      )}

      {phase === "expired" && (
        <Panel className="p-6">
          <StatePill label="Request expired" tone="danger" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            This approval window has closed. Go back to the Mac and generate a new QR code.
          </p>
        </Panel>
      )}

      {phase === "denied" && (
        <Panel className="p-6">
          <StatePill label="Withdrawal denied" tone="danger" />
        </Panel>
      )}

      {phase === "used" && (
        <Panel className="p-6">
          <StatePill label="Already used" tone="danger" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            One-time approval already consumed.
          </p>
        </Panel>
      )}

      {session && (phase === "ready" || phase === "verifying" || phase === "error") && (
        <Panel className="p-6">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between">
              <dt className="text-[var(--muted)]">Filename</dt>
              <dd className="font-mono-tech">{session.filename}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[var(--muted)]">Size</dt>
              <dd className="font-mono-tech">{formatBytes(session.file_size)}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-[var(--muted)]">Fingerprint</dt>
              <dd className="font-mono-tech text-xs">
                {session.package_fingerprint.slice(0, 20)}
              </dd>
            </div>
          </dl>

          <div className="mt-5 flex justify-center">
            <CountdownTimer expiresAt={session.expires_at} onExpire={handleExpire} />
          </div>

          {!identity?.prfSupported && (
            <p className="mt-4 rounded-lg bg-[var(--accent-warn)]/10 px-3 py-2 text-xs text-[var(--accent-warn)]">
              Compatibility mode: Face ID approval is enforced, but the signer key is not
              PRF-bound.
            </p>
          )}

          {errorMessage && (
            <p className="mt-4 rounded-lg bg-[var(--accent-danger)]/10 px-3 py-2 text-sm text-[var(--accent-danger)]">
              {errorMessage}
            </p>
          )}

          <div className="mt-6 flex flex-col gap-3">
            <button
              onClick={handleApprove}
              disabled={phase === "verifying"}
              className="w-full rounded-xl bg-[var(--accent-phone)] px-4 py-4 text-base font-semibold text-black hover:opacity-90 transition-opacity disabled:opacity-50"
            >
              {phase === "verifying" ? "Verifying with Face ID…" : "Authorize with Face ID"}
            </button>
            <button
              onClick={handleDeny}
              disabled={phase === "verifying"}
              className="w-full rounded-xl border border-[var(--border)] px-4 py-3 text-sm text-[var(--muted)] hover:text-[var(--accent-danger)] transition-colors disabled:opacity-50"
            >
              Deny
            </button>
          </div>
        </Panel>
      )}

      {phase === "approved" && (
        <Panel className="p-6 text-center animate-float-in border-[var(--accent-phone)]/30">
          <StatePill label="Face ID verified" tone="success" />
          <p className="mt-3 text-sm text-[var(--muted)]">
            Your co-signer share was sent to the vault, encrypted to its one-time session key.
            Check the Mac to finish releasing the document.
          </p>
        </Panel>
      )}
    </main>
  );
}

export default function ApprovePage() {
  return (
    <Suspense
      fallback={
        <main className="mx-auto flex w-full max-w-md flex-1 items-center justify-center px-5 py-10">
          <StatePill label="Loading…" tone="progress" />
        </main>
      }
    >
      <ApprovePageInner />
    </Suspense>
  );
}
