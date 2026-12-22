/// <reference types="vitest" />
import { defineConfig } from 'vite'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'frozen-heart-python-kit.zip', prefix: 'frozen-heart-python-kit' }),
  ],
  base: '/crypto-lab-frozen-heart/',
  build: { target: 'es2022' },
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
})
