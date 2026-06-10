import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // Proxy every API path to the Go backend during dev so cookies and CORS
      // behave as if the SPA and API share the same host.
      '^/(signup|login|verify-email|password|token|logout|me|admin|oauth|introspect|internal|healthz|readyz)': {
        target: 'http://localhost:8080',
        changeOrigin: false,
      },
    },
  },
});
