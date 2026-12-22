import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  base: '/frame-redact/',
  plugins: [react()],
  // README.md and SECURITY.md are imported from the repository root so the site cannot drift from them.
  server: { fs: { allow: ['..'] } },
});
