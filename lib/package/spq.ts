import { parseSplitKeyPackage, type SplitKeyPackage } from "./schema";
import { computePackageFingerprint } from "./fingerprint";

export function packageToBlob(pkg: SplitKeyPackage): Blob {
  return new Blob([JSON.stringify(pkg, null, 2)], { type: "application/json" });
}

export function downloadPackage(pkg: SplitKeyPackage): void {
  const blob = packageToBlob(pkg);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${pkg.metadata.filename}.spq`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export type ImportResult = {
  pkg: SplitKeyPackage;
  fingerprintValid: boolean;
};

/**
 * Validates shape/version/algorithms via Zod, then independently recomputes the fingerprint
 * to flag JSON-level tampering. This is a friendly early warning — the real cryptographic
 * gate is the AES-GCM authentication tag checked during decryption.
 */
export async function importPackageFromText(text: string): Promise<ImportResult> {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error("Not valid JSON — this doesn't look like a .spq package.");
  }

  const pkg = parseSplitKeyPackage(json);
  const { fingerprint, ...rest } = pkg;
  const recomputed = await computePackageFingerprint(rest);

  return { pkg, fingerprintValid: recomputed === fingerprint };
}

export async function importPackageFromFile(file: File): Promise<ImportResult> {
  return importPackageFromText(await file.text());
}
