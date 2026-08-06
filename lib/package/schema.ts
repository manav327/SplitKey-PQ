import { z } from "zod";

/**
 * Versioned, Zod-validated .spq package format. Every binary field is base64url text.
 * Only these algorithm labels are accepted on import — anything else is rejected as
 * an unsupported version/algorithm combination.
 */

export const SUPPORTED_FORMAT = "splitkey-pq" as const;
export const SUPPORTED_VERSION = 1 as const;

const base64UrlString = z.string().regex(/^[A-Za-z0-9_-]+$/, "must be base64url");

export const AlgorithmsSchema = z.object({
  kem: z.literal("ML-KEM-768"),
  contentEncryption: z.literal("AES-256-GCM"),
  phoneKeyAgreement: z.literal("P-256-ECDH"),
  kdf: z.literal("HKDF-SHA-256"),
});

export const MetadataSchema = z.object({
  filename: z.string().min(1).max(512),
  mimeType: z.string().max(256),
  originalSize: z.number().int().nonnegative(),
  createdAt: z.string(),
  packageId: z.string().uuid(),
  /** The exact enrolled phone this package's share was wrapped for — decryption approval
   * must always be requested from this device, regardless of whichever phone the Mac
   * currently has marked "active". Without this, switching the active phone after
   * encrypting a file made that file undecryptable. */
  phoneDeviceId: z.string(),
});

export const EncryptedFileSchema = z.object({
  ciphertext: base64UrlString,
  iv: base64UrlString,
});

export const MacShareSchema = z.object({
  kemCiphertext: base64UrlString,
  encryptedShare: base64UrlString,
  iv: base64UrlString,
  salt: base64UrlString,
});

export const JwkSchema = z.record(z.string(), z.unknown());

export const PhoneShareSchema = z.object({
  encryptedShare: base64UrlString,
  iv: base64UrlString,
  salt: base64UrlString,
  ephemeralPublicKeyJwk: JwkSchema,
});

export const SplitKeyPackageSchema = z.object({
  format: z.literal(SUPPORTED_FORMAT),
  version: z.literal(SUPPORTED_VERSION),
  algorithms: AlgorithmsSchema,
  metadata: MetadataSchema,
  encryptedFile: EncryptedFileSchema,
  macShare: MacShareSchema,
  phoneShare: PhoneShareSchema,
  fingerprint: base64UrlString,
});

export type SplitKeyPackage = z.infer<typeof SplitKeyPackageSchema>;
export type PackageMetadata = z.infer<typeof MetadataSchema>;

/** Parses and validates an untrusted imported package, rejecting unsupported versions/algorithms. */
export function parseSplitKeyPackage(data: unknown): SplitKeyPackage {
  return SplitKeyPackageSchema.parse(data);
}
