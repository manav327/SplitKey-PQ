import { z } from "zod";

const base64UrlString = z.string().regex(/^[A-Za-z0-9_-]+$/, "must be base64url");
const jwk = z.record(z.string(), z.unknown());

/**
 * request_payload: written once by the Mac when it creates the session.
 * Contains only encrypted phone-share material and public keys — never K, A, or B.
 */
export const SessionRequestPayloadSchema = z.object({
  encryptedPhoneShare: base64UrlString,
  phoneShareIv: base64UrlString,
  phoneShareSalt: base64UrlString,
  packageMacEphemeralPublicKeyJwk: jwk,
  macSessionPublicKeyJwk: jwk,
});
export type SessionRequestPayload = z.infer<typeof SessionRequestPayloadSchema>;

/**
 * response_payload: written once by the phone after Face ID approval.
 * B re-encrypted to the Mac's one-time session key — never plaintext B.
 */
export const SessionResponsePayloadSchema = z.object({
  encryptedTransportShare: base64UrlString,
  transportIv: base64UrlString,
  transportSalt: base64UrlString,
  phoneEphemeralPublicKeyJwk: jwk,
});
export type SessionResponsePayload = z.infer<typeof SessionResponsePayloadSchema>;

export const SessionStatusSchema = z.enum([
  "pending",
  "approved",
  "denied",
  "expired",
  "used",
]);
export type SessionStatus = z.infer<typeof SessionStatusSchema>;

export const ApprovalSessionRowSchema = z.object({
  id: z.string().uuid(),
  capability: z.string(),
  status: SessionStatusSchema,
  device_id: z.string(),
  package_fingerprint: z.string(),
  filename: z.string(),
  file_size: z.number(),
  expires_at: z.string(),
  request_payload: SessionRequestPayloadSchema,
  response_payload: SessionResponsePayloadSchema.nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type ApprovalSessionRow = z.infer<typeof ApprovalSessionRowSchema>;

export const TrustedDeviceRowSchema = z.object({
  device_id: z.string(),
  device_label: z.string(),
  public_key_jwk: jwk,
  /** Present only for secure/PRF-mode enrollments — lets the same physical phone recover
   * its enrollment in a fresh browser session via a live Face ID assertion. Null for
   * compatibility-mode enrollments, which have no server-recoverable equivalent. */
  credential_id: base64UrlString.nullable(),
  prf_salt: base64UrlString.nullable(),
  private_key_wrap_salt: base64UrlString.nullable(),
  encrypted_private_key_jwk: base64UrlString.nullable(),
  private_key_iv: base64UrlString.nullable(),
  created_at: z.string(),
});
export type TrustedDeviceRow = z.infer<typeof TrustedDeviceRowSchema>;
