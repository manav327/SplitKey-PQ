import { supabase } from "./client";
import { TrustedDeviceRowSchema, type TrustedDeviceRow } from "./schemas";

export type DeviceRecoveryBundle = {
  credentialId: string; // base64url
  prfSalt: string; // base64url
  privateKeyWrapSalt: string; // base64url
  encryptedPrivateKeyJwk: string; // base64url ciphertext
  privateKeyIv: string; // base64url
};

export async function uploadTrustedDevice(
  deviceId: string,
  deviceLabel: string,
  publicKeyJwk: JsonWebKey,
  /** Omitted for compatibility-mode enrollments — see column comments in schema.sql. */
  recovery?: DeviceRecoveryBundle
): Promise<void> {
  const { error } = await supabase.from("trusted_devices").upsert({
    device_id: deviceId,
    device_label: deviceLabel,
    public_key_jwk: publicKeyJwk,
    credential_id: recovery?.credentialId ?? null,
    prf_salt: recovery?.prfSalt ?? null,
    private_key_wrap_salt: recovery?.privateKeyWrapSalt ?? null,
    encrypted_private_key_jwk: recovery?.encryptedPrivateKeyJwk ?? null,
    private_key_iv: recovery?.privateKeyIv ?? null,
  });
  if (error) throw new Error(`Failed to upload trusted device: ${error.message}`);
}

export async function fetchLatestTrustedDevice(): Promise<TrustedDeviceRow | null> {
  const { data, error } = await supabase
    .from("trusted_devices")
    .select("*")
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`Failed to fetch trusted device: ${error.message}`);
  if (!data) return null;
  return TrustedDeviceRowSchema.parse(data);
}

export async function fetchAllTrustedDevices(): Promise<TrustedDeviceRow[]> {
  const { data, error } = await supabase
    .from("trusted_devices")
    .select("*")
    .order("created_at", { ascending: false })
    .limit(20);
  if (error) throw new Error(`Failed to fetch trusted devices: ${error.message}`);
  return (data ?? []).map((row) => TrustedDeviceRowSchema.parse(row));
}

export async function deleteTrustedDevice(deviceId: string): Promise<void> {
  const { error } = await supabase.from("trusted_devices").delete().eq("device_id", deviceId);
  if (error) throw new Error(`Failed to unlink phone: ${error.message}`);
}
