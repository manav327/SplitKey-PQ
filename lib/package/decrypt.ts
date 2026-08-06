import { base64UrlToBytes, wipeBytes, xorBytes, utf8ToBytes } from "../crypto/bytes";
import { aesGcmDecrypt } from "../crypto/aesgcm";
import { hkdfSha256 } from "../crypto/hkdf";
import { mlKemAdapter } from "../crypto/mlkem";
import { canonicalStringify } from "./canonicalJson";
import type { SplitKeyPackage } from "./schema";

/** Raised whenever AES-GCM (or the ML-KEM decapsulation feeding it) fails authentication —
 * a tampered package, wrong key, or corrupted share all surface as this one error. */
export class PackageAuthenticationError extends Error {
  constructor(message = "AES-GCM authentication failed. Package rejected.") {
    super(message);
    this.name = "PackageAuthenticationError";
  }
}

async function authenticatedDecrypt(
  key: Uint8Array,
  ciphertext: Uint8Array,
  iv: Uint8Array,
  aad?: Uint8Array
): Promise<Uint8Array> {
  try {
    return await aesGcmDecrypt(key, ciphertext, iv, aad);
  } catch {
    throw new PackageAuthenticationError();
  }
}

/** Decapsulates and decrypts the Mac's share A. Requires only the Mac's local ML-KEM private key. */
export async function decryptMacShare(
  pkg: SplitKeyPackage,
  macPrivateKey: Uint8Array
): Promise<Uint8Array> {
  const kemCiphertext = base64UrlToBytes(pkg.macShare.kemCiphertext);

  let sharedSecret: Uint8Array;
  try {
    sharedSecret = await mlKemAdapter.decapsulate(kemCiphertext, macPrivateKey);
  } catch {
    throw new PackageAuthenticationError();
  }

  let wrapKey: Uint8Array | undefined;
  try {
    const salt = base64UrlToBytes(pkg.macShare.salt);
    wrapKey = await hkdfSha256(sharedSecret, salt, "splitkey-pq/mac-share/v1");
    const encryptedShare = base64UrlToBytes(pkg.macShare.encryptedShare);
    const iv = base64UrlToBytes(pkg.macShare.iv);
    return await authenticatedDecrypt(wrapKey, encryptedShare, iv);
  } finally {
    wipeBytes(sharedSecret);
    wipeBytes(wrapKey);
  }
}

/** K = A XOR B. Neither share alone reveals anything about K. */
export function reconstructFileKey(macShareA: Uint8Array, phoneShareB: Uint8Array): Uint8Array {
  return xorBytes(macShareA, phoneShareB);
}

export type DecryptedFile = {
  bytes: Uint8Array;
  filename: string;
  mimeType: string;
};

/** Final step: decrypts the file with the reconstructed K. Metadata is bound as AAD, so a
 * package whose metadata was edited after encryption fails here even if K is correct. */
export async function decryptFile(
  pkg: SplitKeyPackage,
  fileKey: Uint8Array
): Promise<DecryptedFile> {
  const aad = utf8ToBytes(canonicalStringify(pkg.metadata));
  const ciphertext = base64UrlToBytes(pkg.encryptedFile.ciphertext);
  const iv = base64UrlToBytes(pkg.encryptedFile.iv);
  const bytes = await authenticatedDecrypt(fileKey, ciphertext, iv, aad);
  return {
    bytes,
    filename: pkg.metadata.filename,
    mimeType: pkg.metadata.mimeType || "application/octet-stream",
  };
}
