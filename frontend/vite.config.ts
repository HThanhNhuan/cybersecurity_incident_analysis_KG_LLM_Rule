import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Polyfill Map.groupBy for Node < 21 environments during testing
if (typeof (Map as any).groupBy !== 'function') {
  (Map as any).groupBy = function (items: Iterable<any>, keyFn: (item: any) => any) {
    const map = new Map();
    for (const item of items) {
      const key = keyFn(item);
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(item);
    }
    return map;
  };
}

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    host: '127.0.0.1',
  },
  // @ts-ignore vitest config
  test: {
    environment: 'happy-dom',
    globals: true,
    include: ['src/**/*.spec.ts', 'src/**/*.test.ts'],
    exclude: ['UImau/**', 'BEFE/**', 'node_modules/**', 'dist/**'],
    setupFiles: ['./src/__tests__/setup/networkGuard.ts'],
    env: {
      VITE_API_BASE_URL: 'http://api.test.invalid/api/v1',
    },
  },
})

