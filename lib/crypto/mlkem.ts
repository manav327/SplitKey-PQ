/**
 * Post-quantum KEM adapter. This is the ONLY module in the codebase allowed to import
 * from @noble/post-quantum. Everything else talks to the MlKemAdapter interface below,
 * so swapping libraries (e.g. to liboqs-js) only touches this file.
 *
 * Verified API (@noble/post-quantum@0.6.1, src/ml-kem.ts):
 *   ml_kem768.keygen()                      -> { secretKey, publicKey }
 *   ml_kem768.encapsulate(publicKey)        -> { cipherText, sharedSecret }
 *   ml_kem768.decapsulate(cipherText, sk)   -> sharedSecret
 */
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export type MlKemKeyPair = {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
};

export interface MlKemAdapter {
  generateKeyPair(): Promise<MlKemKeyPair>;
  encapsulate(publicKey: Uint8Array): Promise<{
    ciphertext: Uint8Array;
    sharedSecret: Uint8Array;
  }>;
  decapsulate(ciphertext: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array>;
}

class NobleMlKem768Adapter implements MlKemAdapter {
  async generateKeyPair(): Promise<MlKemKeyPair> {
    const { secretKey, publicKey } = ml_kem768.keygen();
    return { publicKey, privateKey: secretKey };
  }

  async encapsulate(
    publicKey: Uint8Array
  ): Promise<{ ciphertext: Uint8Array; sharedSecret: Uint8Array }> {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
    return { ciphertext: cipherText, sharedSecret };
  }

  async decapsulate(ciphertext: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
    return ml_kem768.decapsulate(ciphertext, privateKey);
  }
}

export const mlKemAdapter: MlKemAdapter = new NobleMlKem768Adapter();

export const ML_KEM_ALGORITHM_NAME = "ML-KEM-768" as const;
