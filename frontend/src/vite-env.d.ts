/// <reference types="vite/client" />

interface ImportMetaEnv {
  // Base URL prepended to API paths in src/api/client.ts. Empty/undefined keeps
  // requests host-relative (dev proxy + same-origin prod deploys); set this
  // when the SPA is served from a different origin than the API.
  readonly VITE_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
