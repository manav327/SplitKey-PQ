"use client";

import { useState } from "react";
import { Panel } from "@/components/Panel";
import type { MacIdentity } from "@/lib/storage/macIdentity";
import type { TrustedPhone } from "@/lib/storage/trustedPhone";
import { generateEcdhKeyPair, exportJwk } from "@/lib/crypto/ecdh";
import { randomBytes, bytesToBase64Url } from "@/lib/crypto/bytes";
import { encryptFileToPackage } from "@/lib/package/encrypt";
import { decryptMacShare, PackageAuthenticationError } from "@/lib/package/decrypt";
import { supabase } from "@/lib/supabase/client";
import {
  createApprovalSession,
  approveSession,
  markSessionUsed,
  fetchSessionById,
} from "@/lib/supabase/sessions";
import type { SessionResponsePayload } from "@/lib/supabase/schemas";

type LabResult = { tone: "success" | "danger"; message: string } | null;

async function makeDummyResponsePayload(): Promise<SessionResponsePayload> {
  const kp = await generateEcdhKeyPair();
  return {
    encryptedTransportShare: bytesToBase64Url(randomBytes(48)),
    transportIv: bytesToBase64Url(randomBytes(12)),
    transportSalt: bytesToBase64Url(randomBytes(16)),
    phoneEphemeralPublicKeyJwk: (await exportJwk(kp.publicKey)) as unknown as Record<string, unknown>,
  };
}

export function AttackLab({
  macIdentity,
  trustedPhone,
}: {
  macIdentity: MacIdentity | undefined;
  trustedPhone: TrustedPhone | undefined;
}) {
  const [fakeApprovalResult, setFakeApprovalResult] = useState<LabResult>(null);
  const [tamperResult, setTamperResult] = useState<LabResult>(null);
  const [replayResult, setReplayResult] = useState<LabResult>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function runFakeApproval() {
    if (!trustedPhone) return;
    setBusy("fake");
    setFakeApprovalResult(null);
    try {
      const dummy = await makeDummyResponsePayload();
      const session = await createApprovalSession({
        deviceId: trustedPhone.deviceId,
        packageFingerprint: "attack-lab-test",
        filename: "attack-lab-test.txt",
        fileSize: 0,
        requestPayload: {
          encryptedPhoneShare: dummy.encryptedTransportShare,
          phoneShareIv: dummy.transportIv,
          phoneShareSalt: dummy.transportSalt,
          packageMacEphemeralPublicKeyJwk: dummy.phoneEphemeralPublicKeyJwk,
          macSessionPublicKeyJwk: dummy.phoneEphemeralPublicKeyJwk,
        },
      });

      // The attack: flip the status directly, bypassing approveSession() entirely —
      // exactly what an attacker with database access (or a tampered client) would try.
      await supabase
        .from("approval_sessions")
        .update({ status: "approved" })
        .eq("id", session.id);

      const row = await fetchSessionById(session.id);
      if (row?.status === "approved" && !row.response_payload) {
        setFakeApprovalResult({
          tone: "success",
          message:
            "Approval state changed, but required phone share is missing. Decryption remains impossible.",
        });
      } else {
        setFakeApprovalResult({ tone: "danger", message: "Unexpected: session had a phone share." });
      }
    } catch (err) {
      setFakeApprovalResult({
        tone: "danger",
        message: err instanceof Error ? err.message : "Attack simulation failed.",
      });
    } finally {
      setBusy(null);
    }
  }

  async function runTamperedPackage() {
    if (!macIdentity) return;
    setBusy("tamper");
    setTamperResult(null);
    try {
      // Isolated ephemeral test — a throwaway phone key stands in for a real one since
      // this test only exercises the Mac-share unwrap path.
      const throwawayPhone = await generateEcdhKeyPair();
      const phonePublicKeyJwk = await exportJwk(throwawayPhone.publicKey);
      const testFile = new File(["SplitKey PQ Attack Lab test payload"], "attack-lab-test.txt", {
        type: "text/plain",
      });
      const pkg = await encryptFileToPackage({
        file: testFile,
        macPublicKey: macIdentity.publicKey,
        phonePublicKeyJwk,
        phoneDeviceId: crypto.randomUUID(),
      });

      // Flip one byte in the wrapped Mac share's ciphertext.
      const tampered = { ...pkg, macShare: { ...pkg.macShare } };
      const bytes = Uint8Array.from(atob(tampered.macShare.encryptedShare.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
        c.charCodeAt(0)
      );
      bytes[0] ^= 0xff;
      let binary = "";
      for (const b of bytes) binary += String.fromCharCode(b);
      tampered.macShare.encryptedShare = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

      try {
        await decryptMacShare(tampered, macIdentity.privateKey);
        setTamperResult({ tone: "danger", message: "Unexpected: tampered share decrypted successfully." });
      } catch (err) {
        if (err instanceof PackageAuthenticationError) {
          setTamperResult({ tone: "success", message: err.message });
        } else {
          throw err;
        }
      }
    } catch (err) {
      setTamperResult({
        tone: "danger",
        message: err instanceof Error ? err.message : "Attack simulation failed.",
      });
    } finally {
      setBusy(null);
    }
  }

  async function runReplaySession() {
    if (!trustedPhone) return;
    setBusy("replay");
    setReplayResult(null);
    try {
      const dummy = await makeDummyResponsePayload();
      const session = await createApprovalSession({
        deviceId: trustedPhone.deviceId,
        packageFingerprint: "attack-lab-test",
        filename: "attack-lab-test.txt",
        fileSize: 0,
        requestPayload: {
          encryptedPhoneShare: dummy.encryptedTransportShare,
          phoneShareIv: dummy.transportIv,
          phoneShareSalt: dummy.transportSalt,
          packageMacEphemeralPublicKeyJwk: dummy.phoneEphemeralPublicKeyJwk,
          macSessionPublicKeyJwk: dummy.phoneEphemeralPublicKeyJwk,
        },
      });

      const approved = await approveSession(session.id, session.capability, dummy);
      if (!approved) throw new Error("Setup failed: could not approve test session.");
      await markSessionUsed(session.id, session.capability);

      // Replay: try to approve the same, already-used session again.
      const replaySucceeded = await approveSession(session.id, session.capability, dummy);

      if (!replaySucceeded) {
        setReplayResult({ tone: "success", message: "One-time approval already consumed." });
      } else {
        setReplayResult({ tone: "danger", message: "Unexpected: replay succeeded." });
      }
    } catch (err) {
      setReplayResult({
        tone: "danger",
        message: err instanceof Error ? err.message : "Attack simulation failed.",
      });
    } finally {
      setBusy(null);
    }
  }

  return (
    <Panel className="p-5 border-[var(--accent-danger)]/20">
      <h2 className="text-lg font-semibold text-[var(--accent-danger)]">Vault security audit</h2>
      <p className="mt-1 text-sm text-[var(--muted)]">
        Safe, local, controlled demonstrations that changing a status flag or a byte does not
        grant a withdrawal. Every test here creates its own throwaway session/deposit.
      </p>

      <div className="mt-4 grid gap-4 sm:grid-cols-3">
        <LabCard
          title="Forged authorization"
          description="Flip a session's status to approved directly, without supplying the signer's share."
          buttonLabel="Run"
          disabled={!trustedPhone || busy !== null}
          busy={busy === "fake"}
          onRun={runFakeApproval}
          result={fakeApprovalResult}
        />
        <LabCard
          title="Tampered deposit"
          description="Flip one byte in the wrapped vault share, then try to withdraw it."
          buttonLabel="Run"
          disabled={!macIdentity || busy !== null}
          busy={busy === "tamper"}
          onRun={runTamperedPackage}
          result={tamperResult}
        />
        <LabCard
          title="Replayed approval"
          description="Approve a withdrawal, mark it used, then try to approve it again."
          buttonLabel="Run"
          disabled={!trustedPhone || busy !== null}
          busy={busy === "replay"}
          onRun={runReplaySession}
          result={replayResult}
        />
      </div>
    </Panel>
  );
}

function LabCard({
  title,
  description,
  buttonLabel,
  disabled,
  busy,
  onRun,
  result,
}: {
  title: string;
  description: string;
  buttonLabel: string;
  disabled: boolean;
  busy: boolean;
  onRun: () => void;
  result: LabResult;
}) {
  return (
    <div className="rounded-xl border border-[var(--border)] bg-black/20 p-4">
      <h3 className="text-sm font-semibold">{title}</h3>
      <p className="mt-1 text-xs text-[var(--muted)]">{description}</p>
      <button
        onClick={onRun}
        disabled={disabled}
        className="mt-3 rounded-lg border border-[var(--accent-danger)]/40 px-3 py-1.5 text-xs text-[var(--accent-danger)] hover:bg-[var(--accent-danger)]/10 transition-colors disabled:opacity-30"
      >
        {busy ? "Running…" : buttonLabel}
      </button>
      {result && (
        <p
          className={`mt-3 rounded-lg px-2 py-1.5 text-xs ${
            result.tone === "success"
              ? "bg-[var(--accent-phone)]/10 text-[var(--accent-phone)]"
              : "bg-[var(--accent-danger)]/10 text-[var(--accent-danger)]"
          }`}
        >
          {result.message}
        </p>
      )}
    </div>
  );
}
