import {
  bytesToBase64Url,
  base64UrlToBytes,
  utf8ToBytes,
  bytesToUtf8,
  wipeBytes,
} from "../crypto/bytes";
import { aesGcmEncrypt, aesGcmDecrypt } from "../crypto/aesgcm";
import { hkdfSha256 } from "../crypto/hkdf";

const PRIVATE_KEY_WRAP_INFO = "splitkey-pq/phone-private-key/v1";

export type WrappedPrivateKey = {
  ciphertext: string; // base64url
  iv: string; // base64url
};

/** Wraps the phone's P-256 private key JWK using a key derived (via HKDF) from `wrapSourceSecret`
 * — either a real WebAuthn PRF output (secure mode) or a locally stored device secret
 * (compatibility mode). `wrapSourceSecret` itself is never persisted by this function. */
export async function wrapPhonePrivateKeyJwk(
  privateKeyJwk: JsonWebKey,
  wrapSourceSecret: Uint8Array,
  salt: Uint8Array
): Promise<WrappedPrivateKey> {
  let wrapKey: Uint8Array | undefined;
  try {
    wrapKey = await hkdfSha256(wrapSourceSecret, salt, PRIVATE_KEY_WRAP_INFO);
    const plaintext = utf8ToBytes(JSON.stringify(privateKeyJwk));
    const { ciphertext, iv } = await aesGcmEncrypt(wrapKey, plaintext);
    return { ciphertext: bytesToBase64Url(ciphertext), iv: bytesToBase64Url(iv) };
  } finally {
    wipeBytes(wrapKey);
  }
}

export async function unwrapPhonePrivateKeyJwk(
  wrapped: WrappedPrivateKey,
  wrapSourceSecret: Uint8Array,
  salt: Uint8Array
): Promise<JsonWebKey> {
  let wrapKey: Uint8Array | undefined;
  try {
    wrapKey = await hkdfSha256(wrapSourceSecret, salt, PRIVATE_KEY_WRAP_INFO);
    const plaintext = await aesGcmDecrypt(
      wrapKey,
      base64UrlToBytes(wrapped.ciphertext),
      base64UrlToBytes(wrapped.iv)
    );
    return JSON.parse(bytesToUtf8(plaintext)) as JsonWebKey;
  } finally {
    wipeBytes(wrapKey);
  }
}
