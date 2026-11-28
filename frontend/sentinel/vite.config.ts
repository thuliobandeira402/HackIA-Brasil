import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ command, mode, isPreview }) => {
  const env = loadEnv(mode, '.', '')
  const target = env.SENTINEL_BACKEND_URL || 'http://127.0.0.1:8000'
  return {
    plugins: [react()],
    // Only the development server proxies requests. Production needs a backend
    // URL with CORS or a reverse proxy; server.mjs stays a static file server.
    ...(command === 'serve' && !isPreview && {
      server: {
        proxy: {
          '^/health$': { target, changeOrigin: true },
          '/api': { target, changeOrigin: true },
          '/target': { target, changeOrigin: true },
        },
      },
    }),
  }
})
