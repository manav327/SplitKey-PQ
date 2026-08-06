import { Panel } from "@/components/Panel";

function Step({
  n,
  title,
  children,
  done,
}: {
  n: number;
  title: string;
  children: React.ReactNode;
  done?: boolean;
}) {
  return (
    <li className="flex gap-3">
      <span
        className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold ${
          done
            ? "bg-[var(--accent-phone)] text-black"
            : "border border-[var(--border)] text-[var(--muted)]"
        }`}
      >
        {done ? "✓" : n}
      </span>
      <div>
        <p className="text-sm font-medium">{title}</p>
        <p className="mt-0.5 text-sm text-[var(--muted)]">{children}</p>
      </div>
    </li>
  );
}

export function UsageGuide({
  macIdentityReady,
  phoneLinked,
}: {
  macIdentityReady: boolean;
  phoneLinked: boolean;
}) {
  return (
    <Panel className="mb-6 p-5">
      <h2 className="text-lg font-semibold">How the vault works</h2>
      <p className="mt-1 text-sm text-[var(--muted)]">
        Every document is protected by two halves of a key: one half lives on this Mac, the
        other half only your iPhone (via Face ID) can unlock. Follow these steps in order.
      </p>
      <ol className="mt-5 flex flex-col gap-4">
        <Step n={1} title="Generate this Mac's vault identity" done={macIdentityReady}>
          One-time setup. Click &quot;Generate Mac quantum-safe identity&quot; below.
        </Step>
        <Step n={2} title="Authorize a signer" done={phoneLinked}>
          One-time setup. Click &quot;Add a signer&quot; below, then scan the QR code with your
          iPhone&apos;s Camera app and approve with Face ID.
        </Step>
        <Step n={3} title="Deposit a document (do this to protect a file)">
          Choose a file in &quot;Deposit a document&quot;, click Deposit, then download the
          <span className="font-mono-tech"> .spq</span> package it creates. That file is now
          useless without both this Mac and the authorized iPhone.
        </Step>
        <Step n={4} title="Withdraw a document (do this to open a protected file)">
          In &quot;Withdraw a document&quot;, choose the
          <span className="font-mono-tech"> .spq</span> file. A QR code appears automatically —
          scan it with the iPhone and approve with Face ID. The Mac finishes releasing it on
          its own and gives you a download button.
        </Step>
      </ol>
    </Panel>
  );
}
