import { get, set, del } from "idb-keyval";
import { splitKeyStore } from "./db";

const PHONE_IDENTITY_KEY = "phone-identity-v1";

/**
 * Local-only phone enrollment record. The private key JWK is stored only in its
 * AES-256-GCM-wrapped form; the wrapping key is derived from the WebAuthn PRF output
 * (or, in compatibility mode, released after a plain passkey assertion) and is never persisted.
 */
export type PhoneIdentity = {
  deviceId: string;
  deviceLabel: string;
  credentialId: string; // base64url
  prfSalt: string; // base64url, used as the PRF extension's eval.first input
  prfSupported: boolean;
  privateKeyWrapSalt: string; // base64url, HKDF salt
  encryptedPrivateKeyJwk: string; // base64url ciphertext of the JSON-stringified JWK
  privateKeyIv: string; // base64url
  publicKeyJwk: JsonWebKey;
  createdAt: string;
  /**
   * Compatibility-mode only: a locally stored random secret used in place of a PRF output
   * to derive the wrapping key. Its presence is exactly what makes compatibility mode weaker
   * than PRF mode — this secret sits at rest on the device instead of being derived fresh
   * from a biometric-gated PRF evaluation every time.
   */
  compatDeviceSecret?: string; // base64url, only set when prfSupported is false
};

export async function getPhoneIdentity(): Promise<PhoneIdentity | undefined> {
  return get<PhoneIdentity>(PHONE_IDENTITY_KEY, splitKeyStore);
}

export async function savePhoneIdentity(identity: PhoneIdentity): Promise<void> {
  await set(PHONE_IDENTITY_KEY, identity, splitKeyStore);
}

export async function resetPhoneIdentity(): Promise<void> {
  await del(PHONE_IDENTITY_KEY, splitKeyStore);
}
