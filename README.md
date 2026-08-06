# SplitKey PQ

**Post-quantum file protection that requires a Face ID-authorized cryptographic share from an iPhone.**

## The pitch

Sensitive files stolen today may remain valuable long enough to be attacked by future quantum
computers. SplitKey PQ protects files with standardized post-quantum key establishment
(ML-KEM-768) while dividing the actual decryption authority between a Mac and a trusted iPhone.

**The iPhone does not merely approve the request — it contributes a Face ID-authorized
cryptographic share that the Mac mathematically needs to reconstruct the file key.** Flipping an
"approved" boolean in a database is not enough to decrypt anything: the Mac still needs the real
phone share, delivered encrypted, over an authenticated one-time channel.

## Threat model

**What this defends against:**
- A Mac compromised *after* a file was encrypted cannot decrypt it alone — the AES-256 file key
  is split into two shares (`K = A XOR B`), and the Mac only ever holds `A`.
- A stolen/replayed database row (`approval_sessions.status = 'approved'`) does not grant
  decryption, because the phone share `B` is a separate, independently-encrypted value that
  must actually be present and decryptable.
- A future large-scale quantum computer that breaks classical public-key crypto (RSA/ECC) does
  not retroactively expose the Mac share, because it's wrapped with ML-KEM-768 (a NIST-standardized
  post-quantum KEM), not RSA/ECC.
- Tampering with the `.spq` package (bit flips, edited metadata) is caught by AES-GCM
  authentication tags and an independent fingerprint check.
- A stale or already-used approval session cannot be replayed to authorize a second decryption.

**What this does *not* defend against** (see [Known limitations](#known-limitations) and
[Security disclaimers](#security-disclaimers)):
- A Mac compromised *while the user is actively decrypting* (attacker reads process memory
  during the brief window the plaintext file key and file exist in JS heap).
- A stolen, unlocked iPhone with an already-authenticated session.
- Supabase's anon-key RLS policies here are intentionally permissive ("hackathon-grade") — see
  `supabase/schema.sql`.
- Formal, audited cryptographic implementation review. This is a prototype built for a demo.

## Architecture

```
┌─────────────────────────────┐                      ┌──────────────────────────────┐
│             MAC              │                      │            IPHONE             │
│                               │                      │                                │
│  ML-KEM-768 identity          │                      │  WebAuthn passkey (Face ID)    │
│  (private key never leaves    │                      │  + PRF extension               │
│   IndexedDB)                  │                      │  P-256 phone encryption key     │
│                               │                      │  (private key wrapped by a key  │
│  Encrypt: K = random          │                      │   derived from the PRF output)  │
│    B = random (phone share)   │                      │                                │
│    A = K XOR B (mac share)    │                      │                                │
│    file <- AES-256-GCM(K)     │                      │                                │
│    A <- wrapped via ML-KEM-768│                      │                                │
│    B <- wrapped via P-256 ECDH│                      │                                │
│         to phone's public key │                      │                                │
│                               │                      │                                │
│  Decrypt: recover A locally    │                      │                                │
│    create one-time session    │   Supabase Realtime  │                                │
│    key, publish QR ───────────┼──────────────────────┼──▶ scan QR, fetch session       │
│                               │    (encrypted-only)   │    Face ID + PRF -> unwrap key  │
│                               │                      │    decrypt B -> re-encrypt to   │
│                               │◀─────────────────────┼──── Mac's one-time session key   │
│    decrypt B, K = A XOR B     │   (encrypted-only)   │                                │
│    decrypt file with K        │                      │                                │
└─────────────────────────────┘                      └──────────────────────────────┘
```

All cryptography (AES-GCM, HKDF, ECDH, ML-KEM) runs **client-side in the browser** on both
devices. Supabase only ever sees already-encrypted blobs, public keys, IVs, salts, and plain
metadata (filename/size/fingerprint) — never the plaintext file, the complete file key, the Mac
share, or an unencrypted phone share.

## Algorithm roles

| Algorithm | Role |
|---|---|
| **ML-KEM-768** (FIPS 203) | Post-quantum key encapsulation used to wrap the Mac's share `A`. The Mac's private key never leaves its browser. |
| **AES-256-GCM** | Symmetric encryption for the file itself, for each wrapped share, and for the session-transport re-encryption of `B`. Provides confidentiality *and* tamper-detection (auth tag). |
| **P-256 ECDH** | Classical key agreement used twice: (1) Mac → phone, to wrap share `B` to the phone's long-term public key; (2) phone → Mac, to re-encrypt `B` to the Mac's one-time session public key during approval. |
| **HKDF-SHA-256** | Derives every AES-256-GCM key from a shared secret (ML-KEM shared secret, ECDH shared secret, or WebAuthn PRF output) plus a random salt and a fixed context string. |
| **SHA-256** | Package fingerprinting — a canonical JSON serialization of every security-relevant field is hashed so tampering with any field is detectable before decryption is attempted. |
| **WebAuthn + PRF extension** | Face ID-gated secret derivation on the iPhone. The PRF output (not a biometric, not exposed to the app) is the HKDF input that unwraps the phone's private key. |

**What this is *not*:** ML-KEM does not encrypt the whole file directly — it only wraps a 32-byte
share. ML-DSA (if enabled, see [Stretch goal](#stretch-goal-ml-dsa-signing)) is a *signature*
algorithm, not encryption. Face ID data itself is never available to this app — only WebAuthn's
pass/fail plus (in PRF mode) an opaque PRF output.

## Project layout

```
src/
  app/
    page.tsx                    Landing page
    vault/page.tsx               Mac vault (encrypt, import/decrypt, QR, Attack Lab)
    vault/AttackLab.tsx
    setup-phone/page.tsx         iPhone passkey + phone key enrollment
    approve/[sessionId]/page.tsx Mobile approval screen
  lib/
    crypto/                      bytes, hash, aes-gcm, hkdf, ecdh, ml-kem adapter
    package/                     .spq schema, fingerprint, encrypt/decrypt, transport
    storage/                     IndexedDB (Mac identity, phone identity, trusted phone cache)
    supabase/                    client, session/device data access, Zod schemas
    webauthn/                    passkey creation + PRF/plain assertions
supabase/schema.sql              Full SQL setup (tables, RLS, realtime publication)
```

The **only** file allowed to import `@noble/post-quantum` is `src/lib/crypto/mlkem.ts` —
swapping post-quantum libraries only touches that one adapter.

## Setup instructions

### 1. Install

```bash
npm install
```

### 2. Supabase project

1. Create a free project at [supabase.com](https://supabase.com).
2. Open **SQL Editor** → paste the entire contents of `supabase/schema.sql` → **Run**.
   This creates `trusted_devices` and `approval_sessions`, enables RLS with permissive
   hackathon-grade policies, and adds `approval_sessions` to the `supabase_realtime` publication.
3. Go to **Project Settings → API** and copy the **Project URL** and **anon public** key
   (never the `service_role` key).

### 3. Environment variables

```bash
cp .env.example .env.local
```

Fill in:

```
NEXT_PUBLIC_SUPABASE_URL=https://YOUR-PROJECT-REF.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=YOUR-ANON-PUBLIC-KEY
```

### 4. Run locally

```bash
npm run dev
```

WebAuthn requires a secure context. `localhost` counts as secure for Chrome/Safari on the *same*
machine, but the iPhone enrollment/approval pages need a real HTTPS origin reachable from the
phone — see [Vercel deployment](#vercel-deployment) below. For a same-Mac test of the Mac-only
flows (identity generation, encryption, Attack Lab), `localhost` is fine.

## Vercel deployment

```bash
npm i -g vercel
vercel login
vercel                # first deploy — link/create the project
vercel env add NEXT_PUBLIC_SUPABASE_URL production
vercel env add NEXT_PUBLIC_SUPABASE_ANON_KEY production
vercel --prod
```

Or via the dashboard: import the repo at [vercel.com/new](https://vercel.com/new), add the two
`NEXT_PUBLIC_*` env vars under **Project Settings → Environment Variables**, and deploy. Next.js
App Router projects need no extra build configuration.

Once deployed, everything — Mac vault, phone enrollment, phone approval — runs over the same
HTTPS Vercel URL. This is required for WebAuthn on the iPhone (Safari refuses WebAuthn over plain
HTTP on a non-localhost origin).

## iPhone enrollment instructions

1. On the iPhone, open **Safari** (not Chrome — iOS WebAuthn/PRF support is tied to Safari/WebKit)
   and navigate to your deployed URL + `/setup-phone`.
2. Enter a device label (e.g. "Tejas's iPhone") and tap **Create passkey with Face ID**.
3. Confirm with Face ID / Touch ID / passcode when prompted twice (once to create the passkey,
   once more to evaluate the PRF extension — this is expected).
4. The page reports either:
   - **Secure mode enrolled** — PRF is supported; the phone's private key is wrapped by a key
     derived from the PRF output. Face ID is cryptographically required to unwrap it.
   - **Compatibility mode enrolled** — this authenticator didn't return PRF results. Face ID is
     still enforced via a required WebAuthn assertion, but the wrapping key comes from a
     locally-stored device secret instead of a fresh PRF evaluation. This is clearly weaker and
     labeled as such throughout the UI.
5. The phone's **public** key and device ID are published to Supabase. Go back to the Mac vault
   and click **Check for enrolled phone**.

## Demo script

1. **Mac**: open `/vault` → **Generate Mac quantum-safe identity**.
2. **iPhone**: open `/setup-phone` → enroll (Face ID twice).
3. **Mac**: click **Check for enrolled phone** → should link.
4. **Mac**: pick a small file (< 20 MB) → **Encrypt** → watch it become a protected package →
   **Download .spq package**.
5. *(Optional narrative beat)* Reload the Mac tab — point out that no plaintext key material
   persisted; only the long-lived ML-KEM identity remains in IndexedDB.
6. **Mac**: in the decrypt panel, **import** the same `.spq` file → Mac recovers share `A` locally
   (no phone yet) → **Request phone approval** → QR code + 60s countdown appear.
7. **iPhone**: scan the QR (Camera app or a second device) → opens `/approve/[sessionId]` →
   shows filename, size, fingerprint, countdown → **Approve with Face ID**.
8. **Mac**: realtime update arrives → phone share received → key reconstructed → file decrypts →
   **Download decrypted file**.
9. **Attack Lab**: run all three demos live —
   - *Fake approval* — flips a session straight to `approved` with no phone share; the app
     reports the phone share is still missing.
   - *Tampered package* — flips one byte in a wrapped share; AES-GCM authentication fails.
   - *Replayed session* — approves, marks used, tries to approve again; blocked as
     already-consumed.
10. Close with the one-liner: *"The iPhone didn't just click yes — it sent cryptographic
    material the Mac needed and didn't have."*

### Backup plan if live demo has issues

- Pre-record a full run (steps 1–9) beforehand as a fallback video.
- Pre-generate a `.spq` package before presenting, in case live encryption has a hiccup — import
  and decrypt flows are the most visually interesting part anyway.
- The Attack Lab tests are self-contained (each creates its own throwaway package/session) and
  don't depend on the live demo's state, so they work even if the main flow needs a reset.
- **Reset demo** button on `/vault` clears local Mac/phone-link state if anything gets into a
  confusing state mid-demo.

## Known limitations

- Hackathon-grade Supabase RLS: policies are permissive (`using (true)`) so the anon key can
  read/write freely with no backend. A production version would gate reads by `capability`
  through a server-side edge function instead. See the comment block at the top of
  `supabase/schema.sql`.
- Single-phone pairing model: the Mac vault fetches the *most recently enrolled* trusted device.
  Fine for a one-Mac-one-iPhone demo; not a multi-user access-control system.
- No account system, no persistent file hosting — by design. Packages are downloaded as `.spq`
  files and sessions expire after 60 seconds.
- 20 MB file size cap for the demo (`MAX_DEMO_FILE_SIZE_BYTES` in `src/lib/package/encrypt.ts`).
- JavaScript cannot guarantee memory is scrubbed. Sensitive byte arrays are explicitly zeroed
  (`wipeBytes`) as soon as they're no longer needed, but this is best-effort, not a guarantee that
  no copy ever existed in memory or was garbage-collected safely.
- ML-DSA signing (sender authenticity) is an optional stretch goal, not implemented by default.

## Security disclaimers

- Face ID **biometric data is never exposed to this app**. WebAuthn only returns a pass/fail
  assertion result and (in PRF mode) an opaque PRF output — not fingerprint/face data.
- ML-KEM-768 wraps a 32-byte share, **not the whole file** — AES-256-GCM encrypts the file
  itself.
- ML-DSA (if used) is a **signature** scheme for sender authenticity, never described here as
  encryption.
- The browser is **not** a certified secure element or hardware security module.
- This prototype has **not** been formally audited.
- A synchronized Apple passkey is **not** guaranteed to be permanently tied to one physical
  iPhone (iCloud Keychain can sync passkeys across a user's devices) — treat "trusted phone" as
  "trusted passkey," not an unclonable hardware root of trust.
- This project is **not unbreakable**. Changing an "approved" boolean does not, by itself,
  provide security — the actual guarantee comes from the AES-GCM-authenticated, ECDH-wrapped
  phone share being genuinely required to reconstruct the file key. But a compromised Mac *during
  active decryption* can still observe the plaintext file and the reconstructed key in memory —
  this system delays and raises the cost of compromise, it does not claim plaintext never enters
  Mac memory during decryption.

## Troubleshooting

**Safari / WebAuthn**
- WebAuthn requires a secure context: `https://` or `localhost`. A Vercel deployment satisfies
  this automatically.
- iOS Safari requires **Settings → Safari → allow the site** if you've previously blocked
  camera/passkey permissions; passkeys otherwise "just work" with no separate permission prompt.
- If `navigator.credentials.create()` throws `NotAllowedError`, the user likely cancelled or the
  authenticator selection (`residentKey: "required"`) isn't supported — try again on a real
  device rather than a simulator.

**PRF extension**
- PRF support varies by iOS version and is only confirmed *after* a real assertion, not at
  creation time — this is why enrollment performs a second Face ID prompt.
- If PRF isn't available, the app automatically falls back to **compatibility mode** (labeled
  clearly in the UI) rather than failing enrollment.

**Supabase Realtime**
- If the Mac never receives the phone's approval, confirm `approval_sessions` was added to the
  `supabase_realtime` publication (the schema SQL does this — `alter publication
  supabase_realtime add table approval_sessions;`). Re-run that line if you created the table a
  different way.
- Check the browser console for a `CHANNEL_ERROR` from the `supabase.channel(...).subscribe()`
  call — usually a sign the anon key or URL is wrong.

**IndexedDB**
- Mac identity, phone identity, and trusted-phone cache all live in IndexedDB
  (`idb-keyval`, database `splitkey-pq`). Private browsing / "Prevent Cross-Site Tracking" modes
  can restrict IndexedDB persistence — use a normal browsing window for the demo.
- Use **Reset demo** (Mac) or **Reset phone enrollment** (iPhone) to clear local state rather than
  manually clearing site data, which also drops the Supabase-side `trusted_devices` link
  reference.

## Stretch goal: ML-DSA signing

Not implemented by default so it never jeopardizes the core split-key workflow. If added, it
should sign the package manifest with ML-DSA and display signature validity + sender fingerprint
— purely for sender *authenticity*, never described as encryption.
