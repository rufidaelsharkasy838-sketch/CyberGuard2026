// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildApiUrl, resolveApiBaseUrl } from '../../src/lib/api';

describe('Frontend Supabase Environment Validation', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it('does not crash when VITE_SUPABASE_URL contains a publishable key instead of an HTTP/HTTPS URL', async () => {
    vi.stubEnv('VITE_SUPABASE_URL', 'sb_publishable_invalid_not_a_url');
    vi.stubEnv('VITE_SUPABASE_ANON_KEY', 'sb_publishable_anon_key');

    const mod = await import('../../src/lib/supabase');

    expect(mod.supabase).toBeNull();
    expect(mod.isSupabaseFrontendConfigured).toBe(false);
    expect(mod.supabaseConfigError).toMatch(/valid HTTP or HTTPS Project URL/i);
    // Ensure the raw invalid env value is never echoed into the error message
    expect(mod.supabaseConfigError).not.toContain('sb_publishable_');
  });

  it('does not crash when VITE_SUPABASE_URL uses an unsupported scheme like ftp:', async () => {
    vi.stubEnv('VITE_SUPABASE_URL', 'ftp://example.supabase.co');
    vi.stubEnv('VITE_SUPABASE_ANON_KEY', 'anon-key');

    const mod = await import('../../src/lib/supabase');

    expect(mod.supabase).toBeNull();
    expect(mod.isSupabaseFrontendConfigured).toBe(false);
    expect(mod.supabaseConfigError).toBeTruthy();
  });

  it('does not initialize browser client when VITE_SUPABASE_ANON_KEY is missing', async () => {
    vi.stubEnv('VITE_SUPABASE_URL', 'https://example-project.supabase.co');
    vi.stubEnv('VITE_SUPABASE_ANON_KEY', '');

    const mod = await import('../../src/lib/supabase');

    expect(mod.supabase).toBeNull();
    expect(mod.isSupabaseFrontendConfigured).toBe(false);
    expect(mod.supabaseConfigError).toBeNull();
  });

  it('initializes Supabase browser client cleanly when VITE_SUPABASE_URL is a valid HTTPS URL', async () => {
    vi.stubEnv('VITE_SUPABASE_URL', 'https://example-project.supabase.co');
    vi.stubEnv('VITE_SUPABASE_ANON_KEY', 'public-anon-key-example');

    const mod = await import('../../src/lib/supabase');

    expect(mod.supabase).not.toBeNull();
    expect(mod.isSupabaseFrontendConfigured).toBe(true);
    expect(mod.supabaseConfigError).toBeNull();
  });
});

describe('Frontend API Base URL Resolution', () => {
  it('defaults to relative /api/v1 and supports custom HTTPS origins or relative paths safely', () => {
    expect(resolveApiBaseUrl(undefined)).toBe('/api/v1');
    expect(resolveApiBaseUrl('')).toBe('/api/v1');
    expect(resolveApiBaseUrl('/custom-api/v1/')).toBe('/custom-api/v1');
    expect(resolveApiBaseUrl('https://cyber-guard2026.vercel.app/')).toBe(
      'https://cyber-guard2026.vercel.app/api/v1',
    );
    expect(resolveApiBaseUrl('https://cyber-guard2026.vercel.app/api/v1/')).toBe(
      'https://cyber-guard2026.vercel.app/api/v1',
    );
    expect(resolveApiBaseUrl('javascript:alert(1)')).toBe('/api/v1');
    expect(resolveApiBaseUrl('ftp://invalid.example')).toBe('/api/v1');
  });

  it('builds full API endpoint paths cleanly with or without leading slashes', () => {
    expect(buildApiUrl('health', undefined)).toBe('/api/v1/health');
    expect(buildApiUrl('/incidents', 'https://cyber-guard2026.vercel.app')).toBe(
      'https://cyber-guard2026.vercel.app/api/v1/incidents',
    );
  });
});
