-- SplitKey PQ — hackathon-grade Supabase schema.
-- Realtime coordination only. No plaintext file, complete file key, Mac share, or
-- unencrypted phone share is ever written here — see column comments below.
--
-- RLS NOTE (read this before reusing this schema anywhere real):
-- Policies here are permissive ("true") for both tables so the anon key can read/write
-- freely from the browser with zero backend. That means anyone holding the anon key can
-- list all rows, including other demo sessions' encrypted blobs and public keys. That's
-- fine for a hackathon demo (the encrypted payloads are useless without the offline
-- private keys), but it is NOT a real access-control boundary. A production version would
-- gate reads by `capability` through a server-side edge function instead of trusting RLS
-- to filter on a client-supplied column.

create extension if not exists "pgcrypto";

-- Enrolled phones. Public key material, plus (secure/PRF mode only) an AES-GCM-encrypted
-- copy of the phone's private key so the SAME physical phone can recover its enrollment in
-- a fresh browser session (e.g. after Safari clears site data) by re-deriving the same
-- wrapping key from a fresh Face ID + PRF assertion against its still-present passkey.
-- The plaintext private key is never computed anywhere but the phone, and never leaves it —
-- only ciphertext that requires a live Face ID/PRF assertion on the original passkey to open.
-- Compatibility-mode enrollments (no PRF) intentionally leave these columns null: their
-- wrapping key is a locally-stored device secret with no server-recoverable equivalent, so
-- clearing that browser's storage permanently loses that specific enrollment (expected —
-- re-enrolling is the only option, and the UI says so).
create table if not exists trusted_devices (
  device_id text primary key,
  device_label text not null,
  public_key_jwk jsonb not null,
  credential_id text,
  prf_salt text,
  private_key_wrap_salt text,
  encrypted_private_key_jwk text,
  private_key_iv text,
  created_at timestamptz not null default now()
);

-- Belt-and-suspenders against duplicate enrollments of the same physical phone under the
-- same name racing past the app-level check in setup-phone.
create unique index if not exists trusted_devices_label_unique
  on trusted_devices (lower(device_label));

alter table trusted_devices enable row level security;

drop policy if exists "trusted_devices_all_hackathon_grade" on trusted_devices;
create policy "trusted_devices_all_hackathon_grade"
  on trusted_devices
  for all
  using (true)
  with check (true);

-- Temporary approval sessions. Everything in request_payload/response_payload is either
-- already encrypted, a public key, an IV, a salt, or plain metadata (filename/size/etc).
create table if not exists approval_sessions (
  id uuid primary key default gen_random_uuid(),
  capability text not null,
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'denied', 'expired', 'used')),
  device_id text not null,
  package_fingerprint text not null,
  filename text not null,
  file_size bigint not null,
  expires_at timestamptz not null,
  request_payload jsonb not null,
  response_payload jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table approval_sessions enable row level security;

drop policy if exists "approval_sessions_all_hackathon_grade" on approval_sessions;
create policy "approval_sessions_all_hackathon_grade"
  on approval_sessions
  for all
  using (true)
  with check (true);

-- Keep updated_at fresh on every write so the Mac's realtime subscription can trust it.
create or replace function set_updated_at()
returns trigger as $$
begin
  new.updated_at = now();
  return new;
end;
$$ language plpgsql;

drop trigger if exists trg_approval_sessions_updated_at on approval_sessions;
create trigger trg_approval_sessions_updated_at
  before update on approval_sessions
  for each row
  execute function set_updated_at();

-- Enable Realtime on the sessions table (Mac subscribes to UPDATE events for its session row).
alter publication supabase_realtime add table approval_sessions;

-- SplitKey Treasury: one row per required approver for one payment capsule (grouped by
-- capsule_id). Reuses the exact same wrap/transport crypto shape as approval_sessions —
-- request_payload/response_payload just repeat once per approver instead of once per file.
-- Amount, vendor, and account-last-4 are stored in the clear here (unlike the personal
-- vault's file contents) purely so every approver's phone can display what they're being
-- asked to authorize before approving — the actual payment JSON blob released only after
-- reconstruction is separately encrypted, this is just the display summary.
create table if not exists treasury_sessions (
  id uuid primary key default gen_random_uuid(),
  capsule_id uuid not null,
  capability text not null,
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'denied', 'expired', 'used')),
  device_id text not null,
  device_label text not null,
  vendor text not null,
  amount numeric not null,
  currency text not null default 'USD',
  destination_last4 text not null,
  purpose text not null,
  invoice_number text not null default '',
  risk_score integer not null,
  risk_level text not null check (risk_level in ('LOW', 'MEDIUM', 'HIGH')),
  risk_warnings jsonb not null default '[]'::jsonb,
  required_approvals integer not null,
  fingerprint text not null,
  expires_at timestamptz not null,
  request_payload jsonb not null,
  response_payload jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists treasury_sessions_capsule_id_idx on treasury_sessions (capsule_id);

alter table treasury_sessions enable row level security;

drop policy if exists "treasury_sessions_all_hackathon_grade" on treasury_sessions;
create policy "treasury_sessions_all_hackathon_grade"
  on treasury_sessions
  for all
  using (true)
  with check (true);

drop trigger if exists trg_treasury_sessions_updated_at on treasury_sessions;
create trigger trg_treasury_sessions_updated_at
  before update on treasury_sessions
  for each row
  execute function set_updated_at();

alter publication supabase_realtime add table treasury_sessions;
