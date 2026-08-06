/**
 * P-256 ECDH helpers via Web Crypto. Keys move around as JWK so they can be stored in
 * IndexedDB and embedded in JSON package/session payloads.
 */

export type EcdhKeyPair = {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
};

export async function generateEcdhKeyPair(): Promise<EcdhKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  return { publicKey: keyPair.publicKey, privateKey: keyPair.privateKey };
}

export async function exportJwk(key: CryptoKey): Promise<JsonWebKey> {
  return crypto.subtle.exportKey("jwk", key);
}

export async function importEcdhPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}

export async function importEcdhPrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
}

/** Raw shared secret bytes for both sides of an ECDH exchange (feed straight into HKDF). */
export async function deriveEcdhSharedSecret(
  privateKey: CryptoKey,
  publicKey: CryptoKey
): Promise<Uint8Array> {
  const bits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: publicKey },
    privateKey,
    256
  );
  return new Uint8Array(bits);
}
