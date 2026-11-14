import { defineConfig } from 'vitest/config';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  test: {
    globals: true,
    clearMocks: true,
    environment: 'node',
    fileParallelism: false,
    include: ['tests/**/*.{test,spec}.{ts,tsx}'],
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
      '@sug/dashboard': path.resolve(__dirname, 'src/index.ts'),
      '@sug/shared': path.resolve(__dirname, '../../packages/shared/src/index.ts'),
      '@sug/sdk': path.resolve(__dirname, '../../packages/sdk/src/index.ts'),
    },
  },
});
