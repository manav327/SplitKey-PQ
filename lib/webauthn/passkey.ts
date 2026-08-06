import { randomBytes } from "../crypto/bytes";

const RP_NAME = "SplitKey PQ";
const TIMEOUT_MS = 60_000;

export function isWebAuthnSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential !== "undefined";
}

export type CreatePasskeyResult = {
  credentialId: Uint8Array;
  prfSupported: boolean;
};

/**
 * Creates a new discoverable passkey for this origin, requiring user verification (Face ID /
 * Touch ID / device passcode), and requests the PRF extension. PRF support is only known for
 * certain after this call returns — some authenticators only report it here, not in advance.
 */
export async function createPasskeyCredential(displayName: string): Promise<CreatePasskeyResult> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn is not supported in this browser.");
  }

  const userId = randomBytes(16);
  const challenge = randomBytes(32);

  const credential = (await navigator.credentials.create({
    publicKey: {
      rp: { name: RP_NAME },
      user: {
        id: userId as BufferSource,
        name: displayName,
        displayName,
      },
      challenge: challenge as BufferSource,
      pubKeyCredParams: [
        { type: "public-key", alg: -7 }, // ES256
        { type: "public-key", alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "required",
      },
      extensions: { prf: {} },
      timeout: TIMEOUT_MS,
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error("Passkey creation was cancelled or failed.");
  }

  const extensionResults = credential.getClientExtensionResults();
  const prfSupported = extensionResults.prf?.enabled === true;

  return {
    credentialId: new Uint8Array(credential.rawId),
    prfSupported,
  };
}

export type PrfAssertionResult = {
  prfOutput: Uint8Array | null;
  verified: boolean;
};

/**
 * Requests a passkey assertion with userVerification: "required" and, if supported, evaluates
 * the PRF extension with `prfSalt`. Returns prfOutput === null when the authenticator did not
 * return PRF results (compatibility mode should be used in that case).
 */
export async function getPasskeyAssertionWithPrf(
  credentialId: Uint8Array,
  prfSalt: Uint8Array
): Promise<PrfAssertionResult> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn is not supported in this browser.");
  }

  const challenge = randomBytes(32);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challenge as BufferSource,
      allowCredentials: [{ type: "public-key", id: credentialId as BufferSource }],
      userVerification: "required",
      extensions: {
        prf: { eval: { first: prfSalt as BufferSource } },
      },
      timeout: TIMEOUT_MS,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    return { prfOutput: null, verified: false };
  }

  const extensionResults = assertion.getClientExtensionResults();
  const first = extensionResults.prf?.results?.first;

  return {
    prfOutput: first ? new Uint8Array(first as ArrayBuffer) : null,
    verified: true,
  };
}

/**
 * Compatibility-mode assertion: a plain passkey assertion with userVerification required, and
 * no PRF extension. Face ID / Touch ID / passcode is still enforced by the authenticator —
 * this only means the phone key isn't cryptographically bound to the biometric via PRF.
 */
export async function getPlainPasskeyAssertion(credentialId: Uint8Array): Promise<boolean> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn is not supported in this browser.");
  }

  const challenge = randomBytes(32);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challenge as BufferSource,
      allowCredentials: [{ type: "public-key", id: credentialId as BufferSource }],
      userVerification: "required",
      timeout: TIMEOUT_MS,
    },
  })) as PublicKeyCredential | null;

  return assertion !== null;
}
