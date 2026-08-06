import { get, set, del } from "idb-keyval";
import { splitKeyStore } from "./db";

const TRUSTED_PHONE_KEY = "trusted-phone-v1";

/** Mac-side local cache of the enrolled phone's PUBLIC key only. */
export type TrustedPhone = {
  deviceId: string;
  deviceLabel: string;
  publicKeyJwk: JsonWebKey;
  linkedAt: string;
};

export async function getTrustedPhone(): Promise<TrustedPhone | undefined> {
  return get<TrustedPhone>(TRUSTED_PHONE_KEY, splitKeyStore);
}

export async function saveTrustedPhone(phone: TrustedPhone): Promise<void> {
  await set(TRUSTED_PHONE_KEY, phone, splitKeyStore);
}

export async function resetTrustedPhone(): Promise<void> {
  await del(TRUSTED_PHONE_KEY, splitKeyStore);
}
