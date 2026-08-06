import { bytesToBase64Url, base64UrlToBytes, randomBytes, wipeBytes } from "../crypto/bytes";
import { aesGcmEncrypt, aesGcmDecrypt } from "../crypto/aesgcm";
import { hkdfSha256 } from "../crypto/hkdf";
import {
  generateEcdhKeyPair,
  exportJwk,
  importEcdhPublicKey,
  deriveEcdhSharedSecret,
  type EcdhKeyPair,
} from "../crypto/ecdh";
import type { SessionResponsePayload } from "../supabase/schemas";

const TRANSPORT_INFO = "splitkey-pq/session-transport/v1";

/** Mac's fresh one-time ECDH session keypair, created per approval session (not the
 * long-lived Mac ML-KEM identity). Only its public half ever leaves the Mac. */
export async function generateMacSessionKeyPair(): Promise<EcdhKeyPair> {
  return generateEcdhKeyPair();
}

/** Phone side, step 10 of the approval flow: encrypts B to the Mac's one-time session
 * public key using a fresh phone ephemeral keypair, so only that Mac session can decrypt it. */
export async function encryptShareForTransport(
  phoneShareB: Uint8Array,
  macSessionPublicKeyJwk: JsonWebKey
): Promise<SessionResponsePayload> {
  const phoneEphemeral = await generateEcdhKeyPair();
  const macSessionPublicKey = await importEcdhPublicKey(macSessionPublicKeyJwk);

  let transportSecret: Uint8Array | undefined;
  let transportKey: Uint8Array | undefined;
  try {
    transportSecret = await deriveEcdhSharedSecret(phoneEphemeral.privateKey, macSessionPublicKey);
    const salt = randomBytes(16);
    transportKey = await hkdfSha256(transportSecret, salt, TRANSPORT_INFO);
    const { ciphertext, iv } = await aesGcmEncrypt(transportKey, phoneShareB);
    const phoneEphemeralPublicKeyJwk = await exportJwk(phoneEphemeral.publicKey);

    return {
      encryptedTransportShare: bytesToBase64Url(ciphertext),
      transportIv: bytesToBase64Url(iv),
      transportSalt: bytesToBase64Url(salt),
      phoneEphemeralPublicKeyJwk: phoneEphemeralPublicKeyJwk as unknown as Record<string, unknown>,
    };
  } finally {
    wipeBytes(transportSecret);
    wipeBytes(transportKey);
  }
}

/** Mac side, step 12: recovers B using the one-time session private key it never uploaded. */
export async function decryptShareFromTransport(
  response: SessionResponsePayload,
  macSessionPrivateKey: CryptoKey
): Promise<Uint8Array> {
  const phoneEphemeralPublicKey = await importEcdhPublicKey(
    response.phoneEphemeralPublicKeyJwk as unknown as JsonWebKey
  );

  let transportSecret: Uint8Array | undefined;
  let transportKey: Uint8Array | undefined;
  try {
    transportSecret = await deriveEcdhSharedSecret(macSessionPrivateKey, phoneEphemeralPublicKey);
    const salt = base64UrlToBytes(response.transportSalt);
    transportKey = await hkdfSha256(transportSecret, salt, TRANSPORT_INFO);
    const ciphertext = base64UrlToBytes(response.encryptedTransportShare);
    const iv = base64UrlToBytes(response.transportIv);
    return await aesGcmDecrypt(transportKey, ciphertext, iv);
  } finally {
    wipeBytes(transportSecret);
    wipeBytes(transportKey);
  }
}
