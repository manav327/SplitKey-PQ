import { bytesToBase64Url, utf8ToBytes } from "../crypto/bytes";
import { sha256 } from "../crypto/hash";
import { canonicalStringify } from "./canonicalJson";
import type { SplitKeyPackage } from "./schema";

/** Fields the fingerprint is computed over — everything security-relevant except itself. */
type FingerprintInput = Omit<SplitKeyPackage, "fingerprint">;

export async function computePackageFingerprint(
  pkg: FingerprintInput
): Promise<string> {
  const canonical = canonicalStringify(pkg);
  const digest = await sha256(utf8ToBytes(canonical));
  return bytesToBase64Url(digest);
}

/** Renders a base64url fingerprint as a short, spaced hex string for display. */
export function formatFingerprintForDisplay(fingerprintBase64Url: string): string {
  const bytes = Uint8Array.from(atob(fingerprintBase64Url.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
    c.charCodeAt(0)
  );
  const hex = Array.from(bytes.slice(0, 8))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return hex.replace(/(.{4})/g, "$1 ").trim();
}
