import { randomBytes } from "./bytes";

const AES_GCM_IV_LENGTH = 12;

export interface AesGcmResult {
  ciphertext: Uint8Array;
  iv: Uint8Array;
}

async function importAesKey(rawKey: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", rawKey as BufferSource, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

/**
 * Encrypt with AES-256-GCM. `aad` (additional authenticated data) binds metadata
 * to the ciphertext without encrypting it, so tampering with bound fields fails auth.
 */
export async function aesGcmEncrypt(
  rawKey: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array
): Promise<AesGcmResult> {
  const key = await importAesKey(rawKey);
  const iv = randomBytes(AES_GCM_IV_LENGTH);
  // WebCrypto rejects an explicit `additionalData: undefined` key instead of treating it
  // as omitted, so it's only included in the params object when actually provided.
  const params: AesGcmParams = aad
    ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource }
    : { name: "AES-GCM", iv: iv as BufferSource };
  const ciphertext = await crypto.subtle.encrypt(params, key, plaintext as BufferSource);
  return { ciphertext: new Uint8Array(ciphertext), iv };
}

/** Throws if authentication fails (tampered ciphertext, wrong key, or wrong AAD). */
export async function aesGcmDecrypt(
  rawKey: Uint8Array,
  ciphertext: Uint8Array,
  iv: Uint8Array,
  aad?: Uint8Array
): Promise<Uint8Array> {
  const key = await importAesKey(rawKey);
  const params: AesGcmParams = aad
    ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource }
    : { name: "AES-GCM", iv: iv as BufferSource };
  const plaintext = await crypto.subtle.decrypt(params, key, ciphertext as BufferSource);
  return new Uint8Array(plaintext);
}
