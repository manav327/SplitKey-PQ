import { createClient } from "@supabase/supabase-js";

const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;

if (!supabaseUrl || !supabaseAnonKey) {
  // Thrown lazily (only when actually used) so pages that don't need Supabase still render.
  console.warn(
    "SplitKey PQ: NEXT_PUBLIC_SUPABASE_URL / NEXT_PUBLIC_SUPABASE_ANON_KEY are not set. " +
      "Realtime approval sessions and phone enrollment sync will not work until they are configured."
  );
}

// supabase-js validates the URL synchronously at construction time, so an unconfigured
// deployment (or a build-time prerender pass with no env vars) needs a well-formed
// placeholder rather than an empty string. isSupabaseConfigured() gates all real usage.
export const supabase = createClient(
  supabaseUrl || "https://placeholder.invalid.supabase.co",
  supabaseAnonKey || "placeholder-anon-key"
);

export function isSupabaseConfigured(): boolean {
  return Boolean(supabaseUrl && supabaseAnonKey);
}
