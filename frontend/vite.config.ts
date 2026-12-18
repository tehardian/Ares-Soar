import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const backend = 'http://127.0.0.1:18080'

// The proxy keeps the session cookie same-origin in development.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: true,
    // Files on /mnt/d (WSL drvfs) send no inotify events for edits made in Windows.
    watch: { usePolling: true, interval: 300 },
    proxy: { '/api': backend, '/health': backend, '/ready': backend },
  },
})
