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
      // the console calls on the backend, proxied to avoid CORS.
      '/apis': BACKEND_TARGET,
      '/token': BACKEND_TARGET,
      '/authz': BACKEND_TARGET,
      '/userinfo': BACKEND_TARGET,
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
