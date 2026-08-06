import { supabase } from "./client";
import { randomBytes, bytesToBase64Url } from "../crypto/bytes";
import {
  ApprovalSessionRowSchema,
  type ApprovalSessionRow,
  type SessionRequestPayload,
  type SessionResponsePayload,
} from "./schemas";

const SESSION_TTL_MS = 60_000;

export function generateCapability(): string {
  return bytesToBase64Url(randomBytes(32));
}

export type CreateSessionInput = {
  deviceId: string;
  packageFingerprint: string;
  filename: string;
  fileSize: number;
  requestPayload: SessionRequestPayload;
};

export async function createApprovalSession(
  input: CreateSessionInput
): Promise<ApprovalSessionRow> {
  const capability = generateCapability();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS).toISOString();
  const { data, error } = await supabase
    .from("approval_sessions")
    .insert({
      capability,
      status: "pending",
      device_id: input.deviceId,
      package_fingerprint: input.packageFingerprint,
      filename: input.filename,
      file_size: input.fileSize,
      expires_at: expiresAt,
      request_payload: input.requestPayload,
    })
    .select("*")
    .single();
  if (error || !data) {
    throw new Error(`Failed to create approval session: ${error?.message ?? "unknown error"}`);
  }
  return ApprovalSessionRowSchema.parse(data);
}

/** Fetches a session, requiring the capability to match — the QR's bearer secret. */
export async function fetchSessionByCapability(
  sessionId: string,
  capability: string
): Promise<ApprovalSessionRow | null> {
  const { data, error } = await supabase
    .from("approval_sessions")
    .select("*")
    .eq("id", sessionId)
    .eq("capability", capability)
    .maybeSingle();
  if (error) throw new Error(`Failed to fetch approval session: ${error.message}`);
  if (!data) return null;
  return ApprovalSessionRowSchema.parse(data);
}

export async function fetchSessionById(sessionId: string): Promise<ApprovalSessionRow | null> {
  const { data, error } = await supabase
    .from("approval_sessions")
    .select("*")
    .eq("id", sessionId)
    .maybeSingle();
  if (error) throw new Error(`Failed to fetch approval session: ${error.message}`);
  if (!data) return null;
  return ApprovalSessionRowSchema.parse(data);
}

/** Approves a pending session with the phone's encrypted transport response. One-shot:
 * the `.eq("status", "pending")` guard means a second call (replay) touches zero rows. */
export async function approveSession(
  sessionId: string,
  capability: string,
  responsePayload: SessionResponsePayload
): Promise<boolean> {
  const { data, error } = await supabase
    .from("approval_sessions")
    .update({ status: "approved", response_payload: responsePayload })
    .eq("id", sessionId)
    .eq("capability", capability)
    .eq("status", "pending")
    .select("id");
  if (error) throw new Error(`Failed to approve session: ${error.message}`);
  return (data?.length ?? 0) > 0;
}

export async function denySession(sessionId: string, capability: string): Promise<boolean> {
  const { data, error } = await supabase
    .from("approval_sessions")
    .update({ status: "denied" })
    .eq("id", sessionId)
    .eq("capability", capability)
    .eq("status", "pending")
    .select("id");
  if (error) throw new Error(`Failed to deny session: ${error.message}`);
  return (data?.length ?? 0) > 0;
}

/** Marks an approved session as consumed so it can never be used to decrypt again. */
export async function markSessionUsed(sessionId: string, capability: string): Promise<void> {
  const { error } = await supabase
    .from("approval_sessions")
    .update({ status: "used" })
    .eq("id", sessionId)
    .eq("capability", capability)
    .eq("status", "approved");
  if (error) throw new Error(`Failed to mark session used: ${error.message}`);
}

export function subscribeToSession(
  sessionId: string,
  onChange: (row: ApprovalSessionRow) => void
) {
  const channel = supabase
    .channel(`approval_session:${sessionId}`)
    .on(
      "postgres_changes",
      {
        event: "UPDATE",
        schema: "public",
        table: "approval_sessions",
        filter: `id=eq.${sessionId}`,
      },
      (payload) => {
        const parsed = ApprovalSessionRowSchema.safeParse(payload.new);
        if (parsed.success) onChange(parsed.data);
      }
    )
    .subscribe();

  return () => {
    supabase.removeChannel(channel);
  };
}

export function isSessionExpired(row: Pick<ApprovalSessionRow, "expires_at">): boolean {
  return new Date(row.expires_at).getTime() < Date.now();
}
