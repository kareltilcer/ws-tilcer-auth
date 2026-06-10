// Shared fetch wrapper. Responsibilities:
//   - attach JWT bearer when held in memory
//   - send X-CSRF-Token from the `csrf` cookie on state-changing methods
//   - on 401: try /token/refresh once for the current site, then retry; on
//     failure clear the in-memory token and bubble the 401 up
//   - never use localStorage for tokens (JWT lives in memory only)
//
// Base URL: VITE_API_BASE is baked at build time. Empty (default) keeps requests
// host-relative — required for the dev Vite proxy and for any prod deploy that
// fronts the SPA + API on the same host. Set it to e.g. https://auth.tilcer.cz
// when the SPA is served from a different origin (cross-site cookies still need
// the API origin in the CORS allowlist).

type JsonInit = Omit<RequestInit, 'body'> & { json?: unknown };

const API_BASE = (import.meta.env.VITE_API_BASE ?? '').replace(/\/$/, '');

function resolveURL(path: string): string {
  if (!API_BASE) return path;
  if (/^https?:\/\//i.test(path)) return path;
  return API_BASE + (path.startsWith('/') ? path : '/' + path);
}

let bearer: string | null = null;
let lastSite: string | null = null;
type Listener = () => void;
const listeners = new Set<Listener>();

function notify() {
  for (const fn of listeners) fn();
}

export function getBearer() {
  return bearer;
}

export function setBearer(tok: string | null, site?: string | null) {
  bearer = tok;
  if (site !== undefined) lastSite = site;
  notify();
}

export function getLastSite() {
  return lastSite;
}

export function setLastSite(site: string) {
  lastSite = site;
}

export function subscribeAuth(fn: Listener) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function readCookie(name: string) {
  const m = document.cookie.match(new RegExp('(^|; )' + name + '=([^;]*)'));
  return m ? decodeURIComponent(m[2]) : '';
}

const STATE_CHANGING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function buildHeaders(init: JsonInit): Headers {
  const h = new Headers(init.headers || {});
  if (init.json !== undefined) h.set('Content-Type', 'application/json');
  const method = (init.method || 'GET').toUpperCase();
  if (STATE_CHANGING.has(method)) {
    const csrf = readCookie('csrf');
    if (csrf) h.set('X-CSRF-Token', csrf);
  }
  if (bearer) h.set('Authorization', `Bearer ${bearer}`);
  return h;
}

async function rawFetch(path: string, init: JsonInit): Promise<Response> {
  const body = init.json !== undefined ? JSON.stringify(init.json) : (init as RequestInit).body;
  return fetch(resolveURL(path), {
    ...init,
    headers: buildHeaders(init),
    body: body as BodyInit | null | undefined,
    credentials: 'include',
  });
}

// apiURL is exposed so callers that need a full URL outside of the api() wrapper
// (e.g. window.location = apiURL('/oauth/google/start?site=blog')) can still
// honour VITE_API_BASE.
export function apiURL(path: string): string {
  return resolveURL(path);
}

export class APIError extends Error {
  constructor(public status: number, public payload: unknown) {
    super(typeof payload === 'object' && payload && 'detail' in (payload as Record<string, unknown>) ? String((payload as Record<string, unknown>).detail) : `HTTP ${status}`);
  }
}

let refreshInflight: Promise<boolean> | null = null;

async function tryRefresh(): Promise<boolean> {
  if (!refreshInflight) {
    refreshInflight = (async () => {
      try {
        const res = await rawFetch('/token/refresh', {
          method: 'POST',
          json: lastSite ? { site: lastSite } : {},
        });
        if (!res.ok) return false;
        const body = (await res.json()) as { access_token: string; site: string };
        bearer = body.access_token;
        lastSite = body.site;
        notify();
        return true;
      } finally {
        // Allow another refresh round on the next 401.
        setTimeout(() => { refreshInflight = null; }, 0);
      }
    })();
  }
  return refreshInflight;
}

export async function api<T = unknown>(path: string, init: JsonInit = {}): Promise<T> {
  let res = await rawFetch(path, init);
  if (res.status === 401 && bearer && path !== '/token/refresh') {
    const ok = await tryRefresh();
    if (ok) {
      res = await rawFetch(path, init);
    } else {
      bearer = null;
      notify();
    }
  }
  if (!res.ok) {
    let payload: unknown = null;
    try { payload = await res.json(); } catch { /* not JSON */ }
    throw new APIError(res.status, payload);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}
