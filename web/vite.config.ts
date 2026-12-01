import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The build lands in web/dist, which the Go binary embeds. During
// development, "npm run dev" serves the UI and proxies the API to a running
// ngmym on its default address.
export default defineConfig({
  plugins: [svelte()],
  // dist/.gitkeep stays so the Go embed directive always has a directory.
  build: { outDir: 'dist', emptyOutDir: false, sourcemap: false, target: 'es2022' },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8181',
      '/healthz': 'http://127.0.0.1:8181',
    },
  },
});
