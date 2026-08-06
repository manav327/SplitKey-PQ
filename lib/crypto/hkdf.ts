import { utf8ToBytes } from "./bytes";

/**
 * HKDF-SHA-256 via Web Crypto's native HKDF support (RFC 5869).
 * Returns raw derived bytes so callers can feed them straight into AES-GCM key import.
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  outputLength = 32
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: salt as BufferSource,
      info: utf8ToBytes(info) as BufferSource,
    },
    baseKey,
    outputLength * 8
  );
  return new Uint8Array(bits);
}
