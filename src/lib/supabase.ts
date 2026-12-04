import { createClient, SupabaseClient } from '@supabase/supabase-js';

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL?.trim() ?? '';
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY?.trim() ?? '';

export function isValidSupabaseHttpUrl(value: string): boolean {
  if (!value) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

let client: SupabaseClient | null = null;
let configError: string | null = null;

if (supabaseUrl && !isValidSupabaseHttpUrl(supabaseUrl)) {
  configError =
    'VITE_SUPABASE_URL must be a valid HTTP or HTTPS Project URL (for example, https://<project-ref>.supabase.co).';
} else if (supabaseUrl && supabaseAnonKey) {
  try {
    client = createClient(supabaseUrl, supabaseAnonKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    });
  } catch {
    client = null;
    configError = 'Supabase browser client could not be initialized from current VITE_SUPABASE_* settings.';
  }
}

export const supabase = client;
export const isSupabaseFrontendConfigured = Boolean(client);
export const supabaseConfigError = configError;
