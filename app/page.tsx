import Link from "next/link";
import { AlgorithmBadge } from "@/components/AlgorithmBadge";
import { Panel } from "@/components/Panel";

export default function Home() {
  return (
    <main className="flex flex-1 flex-col items-center justify-center px-6 py-20">
      <div className="w-full max-w-4xl">
        <div className="mb-8 flex flex-wrap items-center gap-2">
          <AlgorithmBadge label="ML-KEM-768" tone="kem" />
          <AlgorithmBadge label="AES-256-GCM" tone="neutral" />
          <AlgorithmBadge label="P-256 ECDH" tone="phone" />
          <AlgorithmBadge label="HKDF-SHA-256" tone="neutral" />
          <AlgorithmBadge label="WebAuthn PRF" tone="phone" />
        </div>

        <h1 className="font-display text-4xl sm:text-5xl font-medium tracking-tight leading-tight">
          SplitKey
        </h1>
        <p className="mt-4 max-w-xl text-lg text-[var(--muted)]">
          A private, post-quantum vault for the documents you can&apos;t afford to lose or
          leak — statements, contracts, deeds, and personal records. This Mac and a Face
          ID-verified iPhone must each contribute a share before anything in the vault is
          released. No single device, and no one else, is ever enough on its own.
        </p>

        <div className="mt-10 grid gap-5">
          <Link
            href="/vault"
            className="group rounded-2xl border border-[var(--accent-kem)]/30 bg-[var(--accent-kem)]/[0.06] p-6 transition-all hover:bg-[var(--accent-kem)]/[0.1] hover:border-[var(--accent-kem)]/50"
          >
            <p className="text-xs font-mono-tech text-[var(--accent-kem)]">PRIVATE VAULT</p>
            <h2 className="font-display mt-1 text-2xl font-medium">SplitKey PQ</h2>
            <p className="mt-2 text-sm text-[var(--muted)]">
              Bank-grade, post-quantum document custody. Deposit any file into the vault and
              it can only be withdrawn with both this Mac and a Face ID-verified share from
              your iPhone.
            </p>
            <span className="mt-4 inline-block text-sm text-[var(--accent-kem)] group-hover:translate-x-1 transition-transform">
              Open the vault →
            </span>
          </Link>
        </div>

        <Panel className="mt-6 p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-sm font-medium">Authorize a signer</p>
              <p className="mt-1 text-sm text-[var(--muted)]">
                Link a Face ID-protected iPhone once — it becomes your co-signer, required to
                approve the release of every document you place in the vault.
              </p>
            </div>
            <Link
              href="/setup-phone"
              className="shrink-0 rounded-xl border border-[var(--accent-phone)]/40 px-4 py-2.5 text-sm font-semibold text-[var(--accent-phone)] hover:bg-[var(--accent-phone)]/10 transition-colors"
            >
              Authorize an iPhone →
            </Link>
          </div>
        </Panel>

        <p className="mt-10 text-xs text-[var(--muted)]">
          Hackathon research prototype — not a certified secure element, not formally
          audited. See the README for the full threat model and limitations.
        </p>
      </div>
    </main>
  );
}
