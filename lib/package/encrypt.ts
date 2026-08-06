import {
  randomBytes,
  xorBytes,
  wipeBytes,
  utf8ToBytes,
  bytesToBase64Url,
} from "../crypto/bytes";
import { aesGcmEncrypt } from "../crypto/aesgcm";
import { hkdfSha256 } from "../crypto/hkdf";
import { mlKemAdapter, ML_KEM_ALGORITHM_NAME } from "../crypto/mlkem";
import {
  generateEcdhKeyPair,
  exportJwk,
  importEcdhPublicKey,
  deriveEcdhSharedSecret,
} from "../crypto/ecdh";
import { canonicalStringify } from "./canonicalJson";
import { computePackageFingerprint } from "./fingerprint";
import {
  SUPPORTED_FORMAT,
  SUPPORTED_VERSION,
  type SplitKeyPackage,
  type PackageMetadata,
} from "./schema";

export const MAX_DEMO_FILE_SIZE_BYTES = 20 * 1024 * 1024; // 20 MB demo cap

export type EncryptFileInput = {
  file: File;
  macPublicKey: Uint8Array;
  phonePublicKeyJwk: JsonWebKey;
  phoneDeviceId: string;
};

/**
 * Splits a fresh AES-256 file key K into Mac share A and phone share B (K = A XOR B),
 * encrypts the file with K, and wraps each share to its owner (ML-KEM-768 for the Mac,
 * P-256 ECDH for the phone). K, A, B, and every intermediate wrapping secret are
 * best-effort zeroed before this function returns.
 */
export async function encryptFileToPackage(
  input: EncryptFileInput
): Promise<SplitKeyPackage> {
  const { file, macPublicKey, phonePublicKeyJwk, phoneDeviceId } = input;

  if (file.size > MAX_DEMO_FILE_SIZE_BYTES) {
    throw new Error(
      `File is ${(file.size / 1024 / 1024).toFixed(1)} MB — this demo caps files at ${
        MAX_DEMO_FILE_SIZE_BYTES / 1024 / 1024
      } MB.`
    );
  }

  const fileBytes = new Uint8Array(await file.arrayBuffer());

  const metadata: PackageMetadata = {
    filename: file.name,
    mimeType: file.type || "application/octet-stream",
    originalSize: fileBytes.length,
    createdAt: new Date().toISOString(),
    packageId: crypto.randomUUID(),
    phoneDeviceId,
  };
  const metadataAad = utf8ToBytes(canonicalStringify(metadata));

  let fileKey: Uint8Array | undefined;
  let phoneShareB: Uint8Array | undefined;
  let macShareA: Uint8Array | undefined;
  let macKemSharedSecret: Uint8Array | undefined;
  let macWrapKey: Uint8Array | undefined;
  let phoneEcdhSharedSecret: Uint8Array | undefined;
  let phoneWrapKey: Uint8Array | undefined;

  try {
    fileKey = randomBytes(32);
    phoneShareB = randomBytes(32);
    macShareA = xorBytes(fileKey, phoneShareB);

    const { ciphertext: fileCiphertext, iv: fileIv } = await aesGcmEncrypt(
      fileKey,
      fileBytes,
      metadataAad
    );

    // --- Mac share: wrapped via ML-KEM-768 encapsulation to the Mac's public identity ---
    const { ciphertext: kemCiphertext, sharedSecret: macSharedSecret } =
      await mlKemAdapter.encapsulate(macPublicKey);
    macKemSharedSecret = macSharedSecret;
    const macSalt = randomBytes(16);
    macWrapKey = await hkdfSha256(macKemSharedSecret, macSalt, "splitkey-pq/mac-share/v1");
    const { ciphertext: macEncryptedShare, iv: macIv } = await aesGcmEncrypt(
      macWrapKey,
      macShareA
    );

    // --- Phone share: wrapped via fresh ephemeral P-256 ECDH to the phone's public key ---
    const macEphemeral = await generateEcdhKeyPair();
    const phonePublicKey = await importEcdhPublicKey(phonePublicKeyJwk);
    phoneEcdhSharedSecret = await deriveEcdhSharedSecret(macEphemeral.privateKey, phonePublicKey);
    const phoneSalt = randomBytes(16);
    phoneWrapKey = await hkdfSha256(
      phoneEcdhSharedSecret,
      phoneSalt,
      "splitkey-pq/phone-share/v1"
    );
    const { ciphertext: phoneEncryptedShare, iv: phoneIv } = await aesGcmEncrypt(
      phoneWrapKey,
      phoneShareB
    );
    const macEphemeralPublicJwk = await exportJwk(macEphemeral.publicKey);

    const withoutFingerprint = {
      format: SUPPORTED_FORMAT,
      version: SUPPORTED_VERSION,
      algorithms: {
        kem: ML_KEM_ALGORITHM_NAME,
        contentEncryption: "AES-256-GCM",
        phoneKeyAgreement: "P-256-ECDH",
        kdf: "HKDF-SHA-256",
      },
      metadata,
      encryptedFile: {
        ciphertext: bytesToBase64Url(fileCiphertext),
        iv: bytesToBase64Url(fileIv),
      },
      macShare: {
        kemCiphertext: bytesToBase64Url(kemCiphertext),
        encryptedShare: bytesToBase64Url(macEncryptedShare),
        iv: bytesToBase64Url(macIv),
        salt: bytesToBase64Url(macSalt),
      },
      phoneShare: {
        encryptedShare: bytesToBase64Url(phoneEncryptedShare),
        iv: bytesToBase64Url(phoneIv),
        salt: bytesToBase64Url(phoneSalt),
        ephemeralPublicKeyJwk: macEphemeralPublicJwk as unknown as Record<string, unknown>,
      },
    } as const satisfies Omit<SplitKeyPackage, "fingerprint">;

    const fingerprint = await computePackageFingerprint(withoutFingerprint);

    return { ...withoutFingerprint, fingerprint };
  } finally {
    wipeBytes(fileKey);
    wipeBytes(phoneShareB);
    wipeBytes(macShareA);
    wipeBytes(macKemSharedSecret);
    wipeBytes(macWrapKey);
    wipeBytes(phoneEcdhSharedSecret);
    wipeBytes(phoneWrapKey);
  }
}
