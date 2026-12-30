import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Vite config for the Argus GUI. 
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 5173, strictPort: false },
  // Tauri's CSP only allows files, so nothing is inlined as a data: URL. The one
  // big chunk is three.js, loaded from disk.
  build: { outDir: "dist", emptyOutDir: true, assetsInlineLimit: 0, chunkSizeWarningLimit: 1200 },
});
