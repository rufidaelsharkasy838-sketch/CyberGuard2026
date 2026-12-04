import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import { ApiError, ApiRequestOptions, apiRequest } from '../lib/api';
import { isSupabaseFrontendConfigured, supabase } from '../lib/supabase';
import { AuthSessionTokens, AuthUser } from '../types/cyberguard';

interface RegisterInput {
  email: string;
  password: string;
  fullName: string;
  department?: string;
}

interface RegisterResult {
  requiresEmailConfirmation: boolean;
  user: AuthUser;
}

interface AuthContextValue {
  user: AuthUser | null;
  accessToken: string | null;
  isLoading: boolean;
  authError: string | null;
  isSupabaseClientReady: boolean;
  clearAuthError: () => void;
  login: (email: string, password: string) => Promise<AuthUser>;
  register: (input: RegisterInput) => Promise<RegisterResult>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<string | null>;
  authorizedFetch: <T>(path: string, options?: Omit<ApiRequestOptions, 'token'>) => Promise<T>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

interface LoginApiResponse {
  session: AuthSessionTokens;
  user: AuthUser;
}

interface RegisterApiResponse {
  requiresEmailConfirmation: boolean;
  session: AuthSessionTokens | null;
  user: AuthUser;
}

interface RefreshApiResponse {
  session: AuthSessionTokens;
  user: AuthUser;
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [authError, setAuthError] = useState<string | null>(null);

  const accessTokenRef = useRef<string | null>(null);
  const refreshTokenRef = useRef<string | null>(null);
  const refreshPromiseRef = useRef<Promise<string | null> | null>(null);

  const syncTokens = useCallback((access: string | null, refresh: string | null) => {
    accessTokenRef.current = access;
    refreshTokenRef.current = refresh;
    setAccessToken(access);
  }, []);

  const clearSessionState = useCallback(
    async (message?: string) => {
      syncTokens(null, null);
      setUser(null);
      if (message) {
        setAuthError(message);
      }
      if (supabase) {
        await supabase.auth.signOut().catch(() => {});
      }
    },
    [syncTokens],
  );

  const hydrateUserFromBackend = useCallback(
    async (token: string, refreshTok: string | null): Promise<AuthUser> => {
      const response = await apiRequest<{ user: AuthUser }>('/auth/me', {
        method: 'GET',
        token,
      });
      syncTokens(token, refreshTok);
      setUser(response.user);
      setAuthError(null);
      return response.user;
    },
    [syncTokens],
  );

  const refreshSession = useCallback(async (): Promise<string | null> => {
    if (refreshPromiseRef.current) {
      return refreshPromiseRef.current;
    }

    const promise = (async (): Promise<string | null> => {
      try {
        if (supabase) {
          const { data, error } = await supabase.auth.refreshSession();
          if (!error && data.session?.access_token) {
            await hydrateUserFromBackend(
              data.session.access_token,
              data.session.refresh_token ?? null,
            );
            return data.session.access_token;
          }
        }

        const currentRefresh = refreshTokenRef.current;
        if (!currentRefresh) {
          return null;
        }

        const refreshed = await apiRequest<RefreshApiResponse>('/auth/refresh', {
          method: 'POST',
          body: { refreshToken: currentRefresh },
        });

        if (supabase && refreshed.session.access_token && refreshed.session.refresh_token) {
          await supabase.auth
            .setSession({
              access_token: refreshed.session.access_token,
              refresh_token: refreshed.session.refresh_token,
            })
            .catch(() => {});
        }

        syncTokens(refreshed.session.access_token, refreshed.session.refresh_token);
        setUser(refreshed.user);
        setAuthError(null);
        return refreshed.session.access_token;
      } catch {
        return null;
      } finally {
        refreshPromiseRef.current = null;
      }
    })();

    refreshPromiseRef.current = promise;
    return promise;
  }, [hydrateUserFromBackend, syncTokens]);

  useEffect(() => {
    let active = true;

    async function initSession() {
      if (!supabase) {
        if (active) setIsLoading(false);
        return;
      }

      try {
        const { data, error } = await supabase.auth.getSession();
        if (error || !data.session?.access_token) {
          if (active) setIsLoading(false);
          return;
        }

        const expiresAtMs =
          typeof data.session.expires_at === 'number' ? data.session.expires_at * 1000 : null;
        if (expiresAtMs !== null && expiresAtMs <= Date.now() + 15_000) {
          const renewedToken = await refreshSession();
          if (!renewedToken && active) {
            await clearSessionState('Your session has expired. Please sign in again.');
          }
          return;
        }

        try {
          await hydrateUserFromBackend(
            data.session.access_token,
            data.session.refresh_token ?? null,
          );
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            const renewedToken = await refreshSession();
            if (!renewedToken && active) {
              await clearSessionState('Your session has expired. Please sign in again.');
            }
          } else if (err instanceof ApiError && err.code === 'ACCOUNT_SUSPENDED') {
            if (active) {
              await clearSessionState('Your account is suspended. Contact an administrator.');
            }
          } else if (active) {
            await clearSessionState();
          }
        }
      } finally {
        if (active) setIsLoading(false);
      }
    }

    initSession();

    if (!supabase) {
      return () => {
        active = false;
      };
    }

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event, session) => {
      if (!active) return;

      if (event === 'SIGNED_OUT' || !session) {
        syncTokens(null, null);
        setUser(null);
        return;
      }

      if (event === 'TOKEN_REFRESHED' && session.access_token) {
        syncTokens(session.access_token, session.refresh_token ?? null);
        void hydrateUserFromBackend(
          session.access_token,
          session.refresh_token ?? null,
        ).catch(async () => {
          await clearSessionState('Your session is no longer valid. Please sign in again.');
        });
      }
    });

    return () => {
      active = false;
      subscription.unsubscribe();
    };
  }, [clearSessionState, hydrateUserFromBackend, refreshSession, syncTokens]);

  const login = useCallback(
    async (email: string, password: string): Promise<AuthUser> => {
      setAuthError(null);
      const data = await apiRequest<LoginApiResponse>('/auth/login', {
        method: 'POST',
        body: { email, password },
      });

      if (supabase && data.session.access_token && data.session.refresh_token) {
        await supabase.auth
          .setSession({
            access_token: data.session.access_token,
            refresh_token: data.session.refresh_token,
          })
          .catch(() => {});
      }

      syncTokens(data.session.access_token, data.session.refresh_token);
      setUser(data.user);
      return data.user;
    },
    [syncTokens],
  );

  const register = useCallback(
    async (input: RegisterInput): Promise<RegisterResult> => {
      setAuthError(null);
      const data = await apiRequest<RegisterApiResponse>('/auth/register', {
        method: 'POST',
        body: input,
      });

      if (data.session?.access_token && data.session?.refresh_token) {
        if (supabase) {
          await supabase.auth
            .setSession({
              access_token: data.session.access_token,
              refresh_token: data.session.refresh_token,
            })
            .catch(() => {});
        }
        syncTokens(data.session.access_token, data.session.refresh_token);
        setUser(data.user);
      }

      return {
        requiresEmailConfirmation: data.requiresEmailConfirmation,
        user: data.user,
      };
    },
    [syncTokens],
  );

  const logout = useCallback(async () => {
    const token = accessTokenRef.current;
    if (token) {
      await apiRequest('/auth/logout', {
        method: 'POST',
        token,
      }).catch(() => {});
    }
    await clearSessionState();
    setAuthError(null);
  }, [clearSessionState]);

  const authorizedFetch = useCallback(
    async <T,>(path: string, options: Omit<ApiRequestOptions, 'token'> = {}): Promise<T> => {
      const token = accessTokenRef.current;
      if (!token) {
        throw new ApiError('Authentication required', 401, 'UNAUTHORIZED');
      }

      try {
        return await apiRequest<T>(path, { ...options, token });
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          const renewed = await refreshSession();
          if (renewed) {
            return await apiRequest<T>(path, { ...options, token: renewed });
          }
          await clearSessionState('Your session has expired. Please sign in again.');
        }
        throw err;
      }
    },
    [clearSessionState, refreshSession],
  );

  const clearAuthError = useCallback(() => setAuthError(null), []);

  return (
    <AuthContext.Provider
      value={{
        user,
        accessToken,
        isLoading,
        authError,
        isSupabaseClientReady: isSupabaseFrontendConfigured,
        clearAuthError,
        login,
        register,
        logout,
        refreshSession,
        authorizedFetch,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider');
  }
  return ctx;
}
