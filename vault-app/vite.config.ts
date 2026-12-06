import { defineConfig } from 'vite';

export default defineConfig({
  root: '.',
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist',
    target: 'esnext',
  },
});
