import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { api, getBearer, setBearer, subscribeAuth, setLastSite } from '../api/client';
import type { TokenResponse, UserDetail, MfaChallenge } from '../api/types';

// AuthContext holds the in-memory JWT, the current site, and the resolved /me.
// JWT and `me` are derived from token; site is sticky so /token/refresh has a hint.

interface AuthState {
  bearer: string | null;
  me: UserDetail | null;
  loading: boolean;
  site: string | null;
  loginPassword: (site: string, email: string, password: string) => Promise<TokenResponse | MfaChallenge>;
  loginMfa: (mfa_token: string, code?: string, backup_code?: string) => Promise<TokenResponse>;
  logout: () => Promise<void>;
  switchSite: (site: string) => Promise<void>;
  signup: (site: string, email: string, password: string, display_name: string) => Promise<void>;
}

const Ctx = createContext<AuthState | null>(null);

function decodeJwt<T = unknown>(tok: string): T | null {
  try {
    const payload = tok.split('.')[1];
    return JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as T;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [bearer, setBearerState] = useState<string | null>(getBearer());
  const [me, setMe] = useState<UserDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [site, setSite] = useState<string | null>(null);

  useEffect(() => {
    const unsub = subscribeAuth(() => setBearerState(getBearer()));
    return () => {
      unsub();
    };
  }, []);

  // On mount, try a token refresh; if the session cookie is fresh we silently sign in.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const tok = await api<TokenResponse>('/token/refresh', { method: 'POST', json: {} });
        if (!cancelled) {
          setBearer(tok.access_token, tok.site);
          setSite(tok.site);
        }
      } catch {
        // no session — anonymous
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, []);

  // Whenever bearer changes (and is set), fetch /me.
  useEffect(() => {
    if (!bearer) { setMe(null); return; }
    let cancelled = false;
    (async () => {
      try {
        const u = await api<UserDetail>('/me');
        if (!cancelled) setMe(u);
      } catch {
        if (!cancelled) setMe(null);
      }
    })();
    return () => { cancelled = true; };
  }, [bearer]);

  const value: AuthState = {
    bearer, me, loading, site,
    async loginPassword(siteKey, email, password) {
      const res = await api<TokenResponse | MfaChallenge>('/login', {
        method: 'POST',
        json: { site: siteKey, email, password },
      });
      if ('mfa_required' in res) return res;
      setBearer(res.access_token, res.site);
      setSite(res.site);
      return res;
    },
    async loginMfa(mfa_token, code, backup_code) {
      const res = await api<TokenResponse>('/login/mfa', {
        method: 'POST',
        json: { mfa_token, code, backup_code },
      });
      setBearer(res.access_token, res.site);
      setSite(res.site);
      return res;
    },
    async logout() {
      try { await api('/logout', { method: 'POST' }); } catch { /* ignore */ }
      setBearer(null);
      setSite(null);
    },
    async switchSite(siteKey) {
      const res = await api<TokenResponse>('/token/refresh', { method: 'POST', json: { site: siteKey } });
      setBearer(res.access_token, res.site);
      setSite(res.site);
    },
    async signup(siteKey, email, password, display_name) {
      setLastSite(siteKey);
      await api('/signup', { method: 'POST', json: { site: siteKey, email, password, display_name } });
    },
  };

  void decodeJwt; // silence unused warning; keep export for future per-claim UI

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth() {
  const v = useContext(Ctx);
  if (!v) throw new Error('useAuth: AuthProvider missing');
  return v;
}
