import { get, set, del } from "idb-keyval";
import { splitKeyStore } from "./db";
import { mlKemAdapter, type MlKemKeyPair } from "../crypto/mlkem";

const MAC_IDENTITY_KEY = "mac-identity-v1";

export type MacIdentity = {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  createdAt: string;
};

export async function getMacIdentity(): Promise<MacIdentity | undefined> {
  return get<MacIdentity>(MAC_IDENTITY_KEY, splitKeyStore);
}

/** Generates a fresh ML-KEM-768 identity and persists it locally. Never leaves the device. */
export async function createMacIdentity(): Promise<MacIdentity> {
  const keyPair: MlKemKeyPair = await mlKemAdapter.generateKeyPair();
  const identity: MacIdentity = {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    createdAt: new Date().toISOString(),
  };
  await set(MAC_IDENTITY_KEY, identity, splitKeyStore);
  return identity;
}

export async function ensureMacIdentity(): Promise<MacIdentity> {
  const existing = await getMacIdentity();
  if (existing) return existing;
  return createMacIdentity();
}

export async function resetMacIdentity(): Promise<void> {
  await del(MAC_IDENTITY_KEY, splitKeyStore);
}
