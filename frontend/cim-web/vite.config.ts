import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Backend bind address; overridable via `CIM_BACKEND_PORT` so dev-time
// runs against a non-default port work without editing the file. The
// default :30050 matches the cim-server default.
const BACKEND_PORT = process.env.CIM_BACKEND_PORT || '30050';
const BACKEND_TARGET = `http://localhost:${BACKEND_PORT}`;

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy: {
      // Management API + OAuth token endpoint + authz check: everything
      // the console calls on the backend, proxied to avoid CORS. The
      // OIDC login surface (/authorize, /login, /callback, /static) is
      // proxied too so the browser's redirect round-trip stays on the
      // dev origin (localhost:3000), which the backend accepts via
      // ALLOW_LOCALHOST_REDIRECT. The console's own /console/callback
      // is deliberately NOT proxied — it is SPA territory.
      '/apis': BACKEND_TARGET,
      '/token': BACKEND_TARGET,
      '/authz': BACKEND_TARGET,
      '/userinfo': BACKEND_TARGET,
      '/authorize': BACKEND_TARGET,
      '/login': BACKEND_TARGET,
      '/callback': BACKEND_TARGET,
      '/static': BACKEND_TARGET,
      '/.well-known': BACKEND_TARGET,
      '/jwks': BACKEND_TARGET,
    },
  },
  build: {
    // The server serves this bundle from <repo>/dist (its static mount
    // when run from the workspace root; this file lives two levels
    // below the repo root inside frontend/cim-web).
    outDir: '../../dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks: (id) => {
          if (id.includes('node_modules')) {
            if (id.includes('react-router')) return 'vendor-router';
            if (id.includes('react-dom') || id.includes('/react/')) {
              return 'vendor-react';
            }
          }
          return undefined;
        },
      },
    },
  },
});
